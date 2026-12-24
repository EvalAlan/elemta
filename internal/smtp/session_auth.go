// internal/smtp/session_auth.go
package smtp

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/EvalAlan/elemta/internal/abuse"
	"github.com/EvalAlan/elemta/internal/auth"
	"github.com/EvalAlan/elemta/internal/logging"
)

// Note: AuthMethod and constants are defined in auth.go

// AuthResult represents the result of an authentication attempt
type AuthResult struct {
	Success   bool
	Username  string
	Method    AuthMethod
	Error     error
	Duration  time.Duration
	Timestamp time.Time
}

// AuthSecurityConfig defines security configuration for authentication
type AuthSecurityConfig struct {
	MaxAuthAttempts        int           // Maximum auth attempts per session
	MaxAuthAttemptsPerIP   int           // Maximum auth attempts per IP
	AuthRateInterval       time.Duration // Rate limiting interval
	AccountLockoutDuration time.Duration // How long to lock accounts
	RequireTLSForPlain     bool          // Require TLS for PLAIN auth
	EnabledMethods         []AuthMethod  // Enabled authentication methods
}

// AuthFailureInfo tracks authentication failure information
type AuthFailureInfo struct {
	Count     int
	LastTime  time.Time
	IPAddress string
}

// AccountLockInfo tracks account lockout information
type AccountLockInfo struct {
	LockedUntil time.Time
	Reason      string
}

// AuthenticationSecurityManager handles authentication security
type AuthenticationSecurityManager struct {
	mu              sync.RWMutex
	config          *AuthSecurityConfig
	ipFailures      map[string]*AuthFailureInfo
	accountLockouts map[string]*AccountLockInfo
	logger          *slog.Logger
}

// NewAuthenticationSecurityManager creates a new authentication security manager
func NewAuthenticationSecurityManager(config *AuthSecurityConfig, logger *slog.Logger) *AuthenticationSecurityManager {
	if config == nil {
		config = &AuthSecurityConfig{
			MaxAuthAttempts:        5,
			MaxAuthAttemptsPerIP:   10,
			AuthRateInterval:       15 * time.Minute,
			AccountLockoutDuration: 30 * time.Minute,
			RequireTLSForPlain:     true,
			EnabledMethods:         []AuthMethod{AuthMethodPlain, AuthMethodLogin},
		}
	}

	return &AuthenticationSecurityManager{
		config:          config,
		ipFailures:      make(map[string]*AuthFailureInfo),
		accountLockouts: make(map[string]*AccountLockInfo),
		logger:          logger.With("component", "auth-security"),
	}
}

// AuthHandler manages SMTP authentication for a session
type AuthHandler struct {
	session             *Session
	state               *SessionState
	authenticator       Authenticator
	securityManager     *AuthenticationSecurityManager
	abuse               *abuse.Engine
	sessionStateMachine *auth.SessionStateMachine
	logger              *slog.Logger
	msgLogger           *logging.MessageLogger
	conn                net.Conn
	authUsername        string
	authPassword        string
	lastValidated       time.Time
}

const smtpAuthRecheckInterval = 30 * time.Second

// NewAuthHandler creates a new authentication handler
func NewAuthHandler(session *Session, state *SessionState, authenticator Authenticator, conn net.Conn, logger *slog.Logger) *AuthHandler {
	securityConfig := &AuthSecurityConfig{
		MaxAuthAttempts:        5,
		MaxAuthAttemptsPerIP:   10,
		AuthRateInterval:       15 * time.Minute,
		AccountLockoutDuration: 30 * time.Minute,
		// PLAIN and LOGIN send the password in the clear; without TLS anyone
		// on the path reads it. Loopback is exempt (see plaintextAuthAllowed),
		// and [auth] allow_plaintext_auth opts out entirely.
		RequireTLSForPlain: true,
		EnabledMethods:     []AuthMethod{AuthMethodPlain, AuthMethodLogin},
	}
	if session != nil && session.config != nil && session.config.Auth != nil && session.config.Auth.AllowPlaintextAuth {
		securityConfig.RequireTLSForPlain = false
	}

	// Replaced by the server's shared manager (see Session.useAuthSecurity);
	// a per-session one only bounds a single connection, and an attacker
	// reconnects.
	securityManager := NewAuthenticationSecurityManager(securityConfig, logger)

	// Create secure session state machine
	ipAddress := conn.RemoteAddr().String()
	userAgent := "SMTP-Client" // SMTP doesn't have user agents, use generic identifier
	sessionStateMachine, err := auth.NewSessionStateMachine(nil, ipAddress, userAgent, logger)
	if err != nil {
		logger.Error("Failed to create session state machine", "error", err)
		// Continue without state machine for backward compatibility
	}

	return &AuthHandler{
		session:             session,
		state:               state,
		authenticator:       authenticator,
		securityManager:     securityManager,
		sessionStateMachine: sessionStateMachine,
		logger:              logger.With("component", "session-auth"),
		msgLogger:           logging.NewMessageLogger(logger.With("component", "auth-logging")),
		conn:                conn,
	}
}

// HandleAuth processes the AUTH command
func (ah *AuthHandler) HandleAuth(ctx context.Context, cmd string) error {
	ah.logger.DebugContext(ctx, "Processing AUTH command", "command", redactCommand(cmd))

	// Use session state machine if available
	if ah.sessionStateMachine != nil {
		// Check if already authenticated using state machine
		if ah.sessionStateMachine.IsAuthenticated() {
			return fmt.Errorf("503 5.5.1 Already authenticated")
		}

		// Transition to authenticating state
		if err := ah.sessionStateMachine.TransitionTo(auth.SessionStateAuthenticating, "auth_command_received"); err != nil {
			ah.logger.Error("Failed to transition to authenticating state", "error", err)
			return fmt.Errorf("421 4.7.0 Authentication system error")
		}
	} else {
		// Fallback to legacy state check
		if ah.state.IsAuthenticated() {
			return fmt.Errorf("503 5.5.1 Already authenticated")
		}
	}

	// Parse AUTH command
	parts := strings.Fields(cmd)
	if len(parts) < 2 {
		ah.logger.WarnContext(ctx, "Invalid AUTH command format", "command", redactCommand(cmd))
		return fmt.Errorf("501 5.5.4 Syntax: AUTH mechanism")
	}

	method := AuthMethod(strings.ToUpper(parts[1]))

	// Validate authentication method
	if !ah.isMethodEnabled(method) {
		ah.logger.WarnContext(ctx, "Authentication method not supported",
			"method", string(method),
			"enabled_methods", ah.securityManager.config.EnabledMethods,
		)
		return fmt.Errorf("504 5.7.4 Authentication mechanism not supported")
	}

	// Check security constraints
	if err := ah.checkSecurityConstraints(ctx, method); err != nil {
		// Back out of authenticating, or a client that retries on this
		// connection gets a misleading system error instead of this refusal.
		if ah.sessionStateMachine != nil {
			_ = ah.sessionStateMachine.TransitionTo(auth.SessionStateFailed, "auth_refused")
		}
		return err
	}

	// Increment auth attempts
	attempts := ah.state.IncrementAuthAttempts(ctx)
	if attempts > ah.securityManager.config.MaxAuthAttempts {
		ah.logger.WarnContext(ctx, "Too many authentication attempts",
			"attempts", attempts,
			"max_attempts", ah.securityManager.config.MaxAuthAttempts,
		)
		return fmt.Errorf("421 4.7.0 Too many authentication attempts")
	}

	// Handle specific authentication method
	switch method {
	case AuthMethodPlain:
		return ah.handleAuthPlain(ctx, cmd)
	case AuthMethodLogin:
		return ah.handleAuthLogin(ctx, cmd)
	case AuthMethodCramMD5:
		return ah.handleAuthCramMD5(ctx)
	default:
		ah.logger.WarnContext(ctx, "Unsupported authentication method", "method", string(method))
		return fmt.Errorf("504 5.7.4 Authentication mechanism not supported")
	}
}

// handleAuthPlain processes PLAIN authentication
func (ah *AuthHandler) handleAuthPlain(ctx context.Context, cmd string) error {
	ah.logger.DebugContext(ctx, "Processing PLAIN authentication")

	// Check TLS requirement for PLAIN auth
	if !ah.plaintextAuthAllowed() {
		ah.logger.WarnContext(ctx, "PLAIN authentication requires TLS")
		return fmt.Errorf("538 5.7.11 Encryption required for requested authentication mechanism")
	}

	parts := strings.Fields(cmd)

	var authData string
	if len(parts) == 3 {
		// AUTH PLAIN <base64-data>
		authData = parts[2]
	} else if len(parts) == 2 {
		// AUTH PLAIN (followed by base64 data on next line)
		if err := ah.session.write("334 "); err != nil {
			return fmt.Errorf("failed to write auth prompt: %w", err)
		}
		if err := ah.session.flush(); err != nil {
			return fmt.Errorf("failed to flush auth prompt: %w", err)
		}

		line, err := ah.readAuthLine()
		if errors.Is(err, errAuthLineTooLong) {
			return err
		}
		if err != nil {
			ah.logger.WarnContext(ctx, "Failed to read auth data", "error", err)
			return fmt.Errorf("failed to read authentication data: %w", err)
		}
		authData = string(line)
	} else {
		return fmt.Errorf("501 5.5.4 Syntax: AUTH PLAIN [<base64-data>]")
	}

	// Validate and decode base64 data
	if err := ah.validateBase64Input(authData); err != nil {
		ah.logger.WarnContext(ctx, "Invalid base64 authentication data", "error", err)
		return fmt.Errorf("535 5.7.8 Authentication credentials invalid")
	}

	decoded, err := base64.StdEncoding.DecodeString(authData)
	if err != nil {
		ah.logger.WarnContext(ctx, "Failed to decode base64 authentication data", "error", err)
		return fmt.Errorf("535 5.7.8 Authentication credentials invalid")
	}

	// Parse PLAIN authentication data: \0username\0password
	parts = strings.Split(string(decoded), "\x00")
	if len(parts) != 3 {
		ah.logger.WarnContext(ctx, "Invalid PLAIN authentication format")
		return fmt.Errorf("535 5.7.8 Authentication credentials invalid")
	}

	// Extract username and password (skip authorization identity)
	username := parts[1]
	password := parts[2]

	return ah.performAuthentication(ctx, username, password, AuthMethodPlain)
}

// maxAuthLine is RFC 4954's limit on a line of an AUTH exchange.
const maxAuthLine = 12288

var errAuthLineTooLong = errors.New("500 5.5.6 Authentication Exchange line is too long")

// readAuthLine reads one client line of an AUTH exchange. ReadLine hands
// back a line longer than the reader's buffer in pieces; taking only the
// first left the rest to be read as the next commands. A line over
// maxAuthLine is read to its end and discarded, so the session stays in
// step, and refused.
func (ah *AuthHandler) readAuthLine() ([]byte, error) {
	var line []byte
	tooLong := false
	for {
		part, more, err := ah.session.reader.ReadLine()
		if err != nil {
			return nil, err
		}
		if !tooLong && len(line)+len(part) <= maxAuthLine {
			line = append(line, part...)
		} else {
			tooLong, line = true, nil
		}
		if !more {
			break
		}
	}
	if tooLong {
		return nil, errAuthLineTooLong
	}
	return line, nil
}

// handleAuthLogin processes LOGIN authentication
func (ah *AuthHandler) handleAuthLogin(ctx context.Context, cmd string) error {
	ah.logger.DebugContext(ctx, "Processing LOGIN authentication")

	// "AUTH LOGIN <base64 username>" sends the username as an initial
	// response (RFC 4954), as Python's smtplib and others do; then only the
	// password is asked for. Prompting for a username anyway took the
	// password line as the username, failed the login, and logged the
	// password as the username it had tried.
	var userLine []byte
	if fields := strings.Fields(cmd); len(fields) >= 3 && fields[2] != "=" {
		userLine = []byte(fields[2])
	} else {
		if err := ah.session.write("334 " + base64.StdEncoding.EncodeToString([]byte("Username:"))); err != nil {
			return fmt.Errorf("failed to write username prompt: %w", err)
		}
		if err := ah.session.flush(); err != nil {
			return fmt.Errorf("failed to flush username prompt: %w", err)
		}
		line, err := ah.readAuthLine()
		if errors.Is(err, errAuthLineTooLong) {
			return err
		}
		if err != nil {
			ah.logger.WarnContext(ctx, "Failed to read username", "error", err)
			return fmt.Errorf("failed to read username: %w", err)
		}
		userLine = line
	}

	// Validate and decode username
	if err := ah.validateBase64Input(string(userLine)); err != nil {
		ah.logger.WarnContext(ctx, "Invalid base64 username", "error", err)
		return fmt.Errorf("535 5.7.8 Authentication credentials invalid")
	}

	usernameBytes, err := base64.StdEncoding.DecodeString(string(userLine))
	if err != nil {
		ah.logger.WarnContext(ctx, "Failed to decode username", "error", err)
		return fmt.Errorf("535 5.7.8 Authentication credentials invalid")
	}
	username := string(usernameBytes)

	// Send password prompt and flush so client sees it before we read
	if err := ah.session.write("334 " + base64.StdEncoding.EncodeToString([]byte("Password:"))); err != nil {
		return fmt.Errorf("failed to write password prompt: %w", err)
	}
	if err := ah.session.flush(); err != nil {
		return fmt.Errorf("failed to flush password prompt: %w", err)
	}

	// Read password
	passLine, err := ah.readAuthLine()
	if errors.Is(err, errAuthLineTooLong) {
		return err
	}
	if err != nil {
		ah.logger.WarnContext(ctx, "Failed to read password", "error", err)
		return fmt.Errorf("failed to read password: %w", err)
	}

	// Validate and decode password
	if err := ah.validateBase64Input(string(passLine)); err != nil {
		ah.logger.WarnContext(ctx, "Invalid base64 password", "error", err)
		return fmt.Errorf("535 5.7.8 Authentication credentials invalid")
	}

	passwordBytes, err := base64.StdEncoding.DecodeString(string(passLine))
	if err != nil {
		ah.logger.WarnContext(ctx, "Failed to decode password", "error", err)
		return fmt.Errorf("535 5.7.8 Authentication credentials invalid")
	}
	password := string(passwordBytes)

	return ah.performAuthentication(ctx, username, password, AuthMethodLogin)
}

// handleAuthCramMD5 processes CRAM-MD5 authentication (disabled for security)
func (ah *AuthHandler) handleAuthCramMD5(ctx context.Context) error {
	ah.logger.WarnContext(ctx, "CRAM-MD5 authentication disabled for security reasons")
	return fmt.Errorf("504 5.7.4 CRAM-MD5 authentication disabled for security reasons")
}

// performAuthentication performs the actual authentication
func (ah *AuthHandler) performAuthentication(ctx context.Context, username, password string, method AuthMethod) error {
	startTime := time.Now()

	// Validate authentication data
	if err := ah.validateAuthenticationData(ctx, username, password); err != nil {
		ah.recordAuthFailure(ctx, username, method, "invalid_request", err, time.Since(startTime))
		return fmt.Errorf("535 5.7.8 Authentication credentials invalid")
	}

	// Check account lockout
	if ah.isAccountLocked(username) {
		ah.logger.WarnContext(ctx, "Account is locked",
			"username", username,
			"method", string(method),
		)
		ah.recordAuthFailure(ctx, username, method, "account_locked", fmt.Errorf("account locked"), time.Since(startTime))
		return fmt.Errorf("535 5.7.8 Account temporarily locked")
	}

	// Perform authentication
	var authenticated, appPassword bool
	var err error
	if ca, ok := ah.authenticator.(clientAuthenticator); ok {
		if ah.session != nil && ah.session.webmailSubmission {
			ctx = withWebmailSubmission(ctx)
		}
		authenticated, err = ca.AuthenticateFrom(watchAppPassword(ctx, &appPassword), username, password, ah.clientIP())
	} else {
		authenticated, err = ah.authenticator.Authenticate(ctx, username, password)
	}
	duration := time.Since(startTime)
	shielded := false
	if authenticated && err == nil && ah.heldBack(ctx, username, appPassword) {
		authenticated, shielded = false, true
	}

	if err != nil || !authenticated {
		ah.logger.WarnContext(ctx, "Authentication failed",
			"username", username,
			"method", string(method),
			"error", err,
			"duration", duration,
		)
		ah.recordAuthFailure(ctx, username, method, authFailureReason(err, shielded), err, duration)
		if ah.session == nil || !ah.session.webmailSubmission {
			ah.abuse.Failure(ctx, ah.conn.RemoteAddr().String(), "smtp", username)
		}

		// Update session state machine if available
		if ah.sessionStateMachine != nil {
			// Transition to failed state
			if err := ah.sessionStateMachine.TransitionTo(auth.SessionStateFailed, "authentication_failed"); err != nil {
				ah.logger.Error("Failed to transition to failed state", "error", err)
			}
		}

		return fmt.Errorf("535 5.7.8 Authentication credentials invalid")
	}

	// Authentication successful
	ah.state.SetAuthenticated(ctx, true, username)
	ah.authUsername, ah.authPassword = username, password
	ah.lastValidated = time.Now()
	// The webmail's port carries its users from inside; it reports their
	// sign-ins itself, from their own addresses.
	if ah.session == nil || !ah.session.webmailSubmission {
		ah.abuse.RecordSignIn(ctx, ah.conn.RemoteAddr().String(), "smtp", username)
	}
	ah.recordAuthSuccess(ctx, username, method, duration)

	// Update session state machine if available
	if ah.sessionStateMachine != nil {
		// Set username in state machine
		if err := ah.sessionStateMachine.SetUsername(username); err != nil {
			ah.logger.Error("Failed to set username in state machine", "error", err)
		}

		// Transition to authenticated state
		if err := ah.sessionStateMachine.TransitionTo(auth.SessionStateAuthenticated, "authentication_successful"); err != nil {
			ah.logger.Error("Failed to transition to authenticated state", "error", err)
			// Continue anyway, but log the error
		}

		// Regenerate session ID to prevent session fixation attacks
		if err := ah.sessionStateMachine.RegenerateSessionID(); err != nil {
			ah.logger.Error("Failed to regenerate session ID", "error", err)
			// Continue anyway, but log the error
		}

		// Set up RBAC context for the authenticated user
		if err := ah.setupRBACContext(ctx, username); err != nil {
			ah.logger.Error("Failed to setup RBAC context", "error", err)
			// Continue anyway, but log the error
		}
	}

	ah.logger.InfoContext(ctx, "Authentication successful",
		"username", username,
		"method", string(method),
		"duration", duration,
	)

	// Send success response to client and flush so client sees it
	if err := ah.session.write("235 2.7.0 Authentication successful"); err != nil {
		ah.logger.ErrorContext(ctx, "Failed to send authentication success response", "error", err)
		return fmt.Errorf("451 4.3.0 Internal server error")
	}
	if err := ah.session.flush(); err != nil {
		ah.logger.ErrorContext(ctx, "Failed to flush authentication success response", "error", err)
		return fmt.Errorf("451 4.3.0 Internal server error")
	}

	return nil
}

// A revoked credential must stop authorizing new mail on an established
// connection. The session keeps the submitted credential only until cleanup.
func (ah *AuthHandler) recheckCredentials(ctx context.Context) error {
	if ah == nil || !ah.state.IsAuthenticated() {
		return nil
	}
	if ah.lastValidated.IsZero() {
		ah.state.SetAuthenticated(ctx, false, "")
		ah.clearCredential()
		return fmt.Errorf("535 5.7.8 Authentication expired; reconnect")
	}
	if time.Since(ah.lastValidated) < smtpAuthRecheckInterval {
		return nil
	}
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if ah.session != nil && ah.session.webmailSubmission {
		checkCtx = withWebmailSubmission(checkCtx)
	}
	var ok bool
	var err error
	if ca, supported := ah.authenticator.(clientAuthenticator); supported {
		ok, err = ca.AuthenticateFrom(checkCtx, ah.authUsername, ah.authPassword, ah.clientIP())
	} else {
		ok, err = ah.authenticator.Authenticate(checkCtx, ah.authUsername, ah.authPassword)
	}
	if err != nil || !ok {
		ah.state.SetAuthenticated(ctx, false, "")
		ah.clearCredential()
		ah.logger.WarnContext(ctx, "SMTP authentication changed during session", "temporary", err != nil)
		if err != nil {
			return fmt.Errorf("454 4.7.0 Authentication unavailable; reconnect")
		}
		return fmt.Errorf("535 5.7.8 Authentication expired; reconnect")
	}
	ah.lastValidated = time.Now()
	return nil
}

func (ah *AuthHandler) clearCredential() {
	ah.authUsername, ah.authPassword = "", ""
	ah.lastValidated = time.Time{}
}

// setupRBACContext sets up RBAC context for the authenticated user
func (ah *AuthHandler) setupRBACContext(ctx context.Context, username string) error {
	if ah.sessionStateMachine == nil {
		return nil // No state machine available
	}

	// Create basic RBAC context (in a real implementation, this would query the user's roles)
	rbacContext := &auth.RBACContext{
		Username:    username,
		Roles:       []string{"user"}, // Default role
		Permissions: []auth.Permission{auth.PermissionSMTPAuth, auth.PermissionSMTPSend},
		LastCheck:   time.Now(),
	}

	// Set RBAC context in session state machine
	if err := ah.sessionStateMachine.SetRBACContext(rbacContext); err != nil {
		return fmt.Errorf("failed to set RBAC context: %w", err)
	}

	ah.logger.Info("RBAC context setup for user",
		"username", username,
		"roles", rbacContext.Roles,
		"permissions", rbacContext.Permissions,
	)

	return nil
}

// CheckPermission checks if the current session has a specific permission
func (ah *AuthHandler) CheckPermission(permission auth.Permission) bool {
	if ah.sessionStateMachine == nil {
		return false // No state machine available
	}

	return ah.sessionStateMachine.HasPermission(permission)
}

// validateBase64Input validates base64 input data
func (ah *AuthHandler) validateBase64Input(input string) error {
	if input == "" {
		return fmt.Errorf("empty input")
	}

	// Check for reasonable length limits
	if len(input) > 1000 {
		return fmt.Errorf("input too long")
	}

	// Check for valid base64 characters
	for _, char := range input {
		//nolint:staticcheck // Readable as-is, De Morgan's law would make it less clear
		if !((char >= 'A' && char <= 'Z') ||
			(char >= 'a' && char <= 'z') ||
			(char >= '0' && char <= '9') ||
			char == '+' || char == '/' || char == '=') {
			return fmt.Errorf("invalid base64 character")
		}
	}

	return nil
}

// validateAuthenticationData validates username and password
func (ah *AuthHandler) validateAuthenticationData(ctx context.Context, username, password string) error {
	// Username validation
	if username == "" {
		ah.logger.WarnContext(ctx, "Empty username provided")
		return fmt.Errorf("empty username")
	}

	if len(username) > 255 {
		ah.logger.WarnContext(ctx, "Username too long", "length", len(username))
		return fmt.Errorf("username too long")
	}

	// Check for suspicious patterns in username
	suspiciousPatterns := []string{
		"'", "\"", ";", "--", "/*", "*/", "xp_", "sp_",
		"UNION", "SELECT", "INSERT", "DELETE", "UPDATE", "DROP",
		"\x00", "\r", "\n",
	}

	usernameUpper := strings.ToUpper(username)
	for _, pattern := range suspiciousPatterns {
		if strings.Contains(usernameUpper, strings.ToUpper(pattern)) {
			ah.logger.WarnContext(ctx, "Suspicious pattern in username",
				"username", username,
				"pattern", pattern,
			)
			return fmt.Errorf("invalid username format")
		}
	}

	// Password validation
	if password == "" {
		ah.logger.WarnContext(ctx, "Empty password provided")
		return fmt.Errorf("empty password")
	}

	if len(password) > 1000 {
		ah.logger.WarnContext(ctx, "Password too long", "length", len(password))
		return fmt.Errorf("password too long")
	}

	return nil
}

// checkSecurityConstraints checks various security constraints
func (ah *AuthHandler) checkSecurityConstraints(ctx context.Context, method AuthMethod) error {
	// Check if method is enabled
	if !ah.isMethodEnabled(method) {
		return fmt.Errorf("504 5.7.4 Authentication mechanism not supported")
	}

	// PLAIN and LOGIN both carry the password in base64, i.e. in the clear.
	if (method == AuthMethodPlain || method == AuthMethodLogin) && !ah.plaintextAuthAllowed() {
		ah.logger.WarnContext(ctx, "Password authentication requires TLS", "method", string(method))
		return fmt.Errorf("538 5.7.11 Encryption required for requested authentication mechanism")
	}

	// Check IP-based rate limiting
	remoteAddr := ah.conn.RemoteAddr().String()
	if ah.session == nil || !ah.session.webmailSubmission {
		if _, blocked := ah.abuse.Blocked(remoteAddr); blocked {
			return fmt.Errorf("421 4.7.1 Too many failed sign-ins from this address; try again later")
		}
	}
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		if ah.isIPRateLimited(host) {
			ah.logger.WarnContext(ctx, "IP rate limited for authentication", "ip", host)
			return fmt.Errorf("421 4.7.0 Too many authentication attempts from this IP")
		}
	}

	return nil
}

// plaintextAuthAllowed reports whether a password may be sent on this
// connection: over TLS, from loopback, or when the operator opted out.
func (ah *AuthHandler) plaintextAuthAllowed() bool {
	if !ah.securityManager.config.RequireTLSForPlain || ah.state.IsTLSActive() {
		return true
	}
	if ip := GetClientIP(ah.conn); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

// lockKey scopes an account lockout to the address that earned it. With the
// manager shared across connections, a lock on the username alone would let
// anyone lock any user out by failing to log in as them.
func (ah *AuthHandler) lockKey(username string) string {
	host := ""
	if ah.conn != nil {
		if h, _, err := net.SplitHostPort(ah.conn.RemoteAddr().String()); err == nil {
			host = h
		}
	}
	return username + "\x00" + host
}

// pruneLocked drops expired failure records and lockouts so the shared maps
// do not grow for every address that ever failed. Caller holds mu.
func (m *AuthenticationSecurityManager) pruneLocked(now time.Time) {
	for ip, f := range m.ipFailures {
		if now.Sub(f.LastTime) > m.config.AuthRateInterval {
			delete(m.ipFailures, ip)
		}
	}
	for key, l := range m.accountLockouts {
		if now.After(l.LockedUntil) {
			delete(m.accountLockouts, key)
		}
	}
}

// isMethodEnabled checks if an authentication method is enabled
func (ah *AuthHandler) isMethodEnabled(method AuthMethod) bool {
	for _, enabled := range ah.securityManager.config.EnabledMethods {
		if enabled == method {
			return true
		}
	}
	return false
}

// isIPRateLimited checks if an IP is rate limited
func (ah *AuthHandler) isIPRateLimited(ip string) bool {
	ah.securityManager.mu.RLock()
	defer ah.securityManager.mu.RUnlock()

	failure, exists := ah.securityManager.ipFailures[ip]
	if !exists {
		return false
	}

	// Check if rate limit window has passed
	if time.Since(failure.LastTime) > ah.securityManager.config.AuthRateInterval {
		return false
	}

	return failure.Count >= ah.securityManager.config.MaxAuthAttemptsPerIP
}

// isAccountLocked checks if an account is locked
func (ah *AuthHandler) isAccountLocked(username string) bool {
	ah.securityManager.mu.RLock()
	defer ah.securityManager.mu.RUnlock()

	lockInfo, exists := ah.securityManager.accountLockouts[ah.lockKey(username)]
	if !exists {
		return false
	}

	return time.Now().Before(lockInfo.LockedUntil)
}

// authFailureReason names why the directory check refused a sign-in, for the
// log's failure_reason: the client is told no more than before. The
// directories answer a wrong password or an unknown account with false and no
// error, and return an error only when they couldn't be asked.
func authFailureReason(err error, shielded bool) string {
	switch {
	case err != nil:
		return "unavailable"
	case shielded:
		return "account_shielded"
	default:
		return "credentials"
	}
}

// recordAuthFailure records a failed authentication. reason is the log's
// failure_reason: invalid_request, account_locked, account_shielded,
// credentials or unavailable. It used to be left empty, so a refused SMTP
// sign-in couldn't be told from an outage, unlike IMAP, POP3 and the webmail.
func (ah *AuthHandler) recordAuthFailure(ctx context.Context, username string, method AuthMethod, reason string, err error, duration time.Duration) {
	ah.securityManager.mu.Lock()
	defer ah.securityManager.mu.Unlock()
	if len(ah.securityManager.ipFailures) > 10000 {
		ah.securityManager.pruneLocked(time.Now())
	}

	// Record IP failure
	remoteAddr := ah.conn.RemoteAddr().String()
	if host, _, splitErr := net.SplitHostPort(remoteAddr); splitErr == nil {
		if failure, exists := ah.securityManager.ipFailures[host]; exists {
			failure.Count++
			failure.LastTime = time.Now()
		} else {
			ah.securityManager.ipFailures[host] = &AuthFailureInfo{
				Count:     1,
				LastTime:  time.Now(),
				IPAddress: host,
			}
		}
	}

	// Log structured authentication event
	ah.msgLogger.LogAuthentication(logging.AuthContext{
		Success:       false,
		Username:      username,
		AuthMethod:    string(method),
		ClientIP:      remoteAddr,
		SessionID:     ah.session.sessionID,
		AttemptTime:   time.Now(),
		TLSActive:     ah.state.IsTLSActive(),
		FailureReason: reason,
	})

	// Check if account should be locked
	attempts := ah.state.GetAuthAttempts()
	if attempts >= ah.securityManager.config.MaxAuthAttempts {
		ah.securityManager.accountLockouts[ah.lockKey(username)] = &AccountLockInfo{
			LockedUntil: time.Now().Add(ah.securityManager.config.AccountLockoutDuration),
			Reason:      "Too many failed authentication attempts",
		}

		ah.logger.WarnContext(ctx, "Account locked due to failed authentication attempts",
			"username", username,
			"method", string(method),
			"attempts", attempts,
			"ip", remoteAddr,
		)
	}

	// Log security event
	ah.logger.WarnContext(ctx, "Authentication failure recorded",
		"username", username,
		"method", string(method),
		"error", err,
		"duration", duration,
		"attempts", attempts,
		"ip", remoteAddr,
	)
}

// recordAuthSuccess records a successful authentication
func (ah *AuthHandler) recordAuthSuccess(ctx context.Context, username string, method AuthMethod, duration time.Duration) {
	ah.securityManager.mu.Lock()
	defer ah.securityManager.mu.Unlock()

	// Clear IP failures on successful auth
	remoteAddr := ah.conn.RemoteAddr().String()
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		delete(ah.securityManager.ipFailures, host)
	}

	// Clear account lockout
	delete(ah.securityManager.accountLockouts, username)

	// Log structured authentication event
	ah.msgLogger.LogAuthentication(logging.AuthContext{
		Success:     true,
		Username:    username,
		AuthMethod:  string(method),
		ClientIP:    remoteAddr,
		SessionID:   ah.session.sessionID,
		AttemptTime: time.Now(),
		TLSActive:   ah.state.IsTLSActive(),
	})

	// Log security event
	ah.logger.InfoContext(ctx, "Authentication success recorded",
		"username", username,
		"method", string(method),
		"duration", duration,
		"ip", remoteAddr,
	)
}

// GetEnabledMethods returns the list of enabled authentication methods
func (ah *AuthHandler) GetEnabledMethods() []AuthMethod {
	return ah.securityManager.config.EnabledMethods
}

// GetAuthMethodsString returns enabled methods as EHLO response string
func (ah *AuthHandler) GetAuthMethodsString() string {
	methods := make([]string, len(ah.securityManager.config.EnabledMethods))
	for i, method := range ah.securityManager.config.EnabledMethods {
		methods[i] = string(method)
	}
	return strings.Join(methods, " ")
}

// Cleanup performs cleanup of expired entries
func (ah *AuthHandler) Cleanup(ctx context.Context) {
	ah.clearCredential()
	ah.securityManager.mu.Lock()
	defer ah.securityManager.mu.Unlock()

	now := time.Now()

	// Clean up expired IP failures
	for ip, failure := range ah.securityManager.ipFailures {
		if now.Sub(failure.LastTime) > ah.securityManager.config.AuthRateInterval {
			delete(ah.securityManager.ipFailures, ip)
		}
	}

	// Clean up expired account lockouts
	for username, lockInfo := range ah.securityManager.accountLockouts {
		if now.After(lockInfo.LockedUntil) {
			delete(ah.securityManager.accountLockouts, username)
		}
	}

	ah.logger.DebugContext(ctx, "Authentication security cleanup completed",
		"remaining_ip_failures", len(ah.securityManager.ipFailures),
		"remaining_lockouts", len(ah.securityManager.accountLockouts),
	)
}

// clientIP is the connecting client's address, or nil when unknown.
func (ah *AuthHandler) clientIP() net.IP {
	if ah.conn == nil {
		return nil
	}
	host, _, err := net.SplitHostPort(ah.conn.RemoteAddr().String())
	if err != nil {
		return nil
	}
	return net.ParseIP(host)
}

// heldBack reports whether a correct password must be answered as a wrong one:
// an account under attack takes its password only from networks it has used,
// so a right guess looks like any other (internal/abuse/targeted.go). App
// passwords are exempt, and the webmail's port, which checks for itself.
func (ah *AuthHandler) heldBack(ctx context.Context, username string, appPassword bool) bool {
	if appPassword || (ah.session != nil && ah.session.webmailSubmission) {
		return false
	}
	return ah.abuse.Shielded(ctx, ah.conn.RemoteAddr().String(), username)
}
