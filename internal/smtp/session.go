// internal/smtp/session_refactored.go
package smtp

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/EvalAlan/elemta/internal/abuse"
	"github.com/EvalAlan/elemta/internal/authresult"
	"github.com/EvalAlan/elemta/internal/dkim"
	"github.com/EvalAlan/elemta/internal/dmarcrpt"
	"github.com/EvalAlan/elemta/internal/queue"
	"github.com/google/uuid"
)

// Session represents a refactored SMTP session with modular components
type Session struct {
	// rcptVerifier, when set, refuses unknown local mailboxes at RCPT time.
	rcptVerifier *recipientVerifier
	// senderPolicies, when set, applies the signed-in user's class of
	// service to what they send (sender_policy.go).
	senderPolicies *senderPolicies
	// dkimSigner signs what this session's signed-in user sends, as it is
	// queued (submission_dkim.go); nil when signing is off.
	dkimSigner *dkim.Signer
	// submission marks a session on the submission port: it must
	// authenticate (or come from allowed_relays) before MAIL FROM.
	submission bool
	// webmailSubmission: the session arrived on the webmail's own
	// submission port (Config.WebmailSubmissionAddr).
	webmailSubmission bool

	// Context for session lifecycle and cancellation
	ctx    context.Context
	cancel context.CancelFunc

	// Core connection components
	conn   net.Conn
	reader *bufio.Reader
	writer *bufio.Writer

	// Modular handlers
	state          *SessionState
	commandHandler *CommandHandler
	authHandler    *AuthHandler
	dataHandler    *DataHandler

	// Configuration and dependencies
	config         *Config
	logger         *slog.Logger
	authenticator  Authenticator
	queueManager   queue.QueueManager
	tlsManager     TLSHandler
	scannerManager *ScannerManager
	accessControl  *AccessControl
	// abuse holds the allow and deny rules; nil is none (internal/abuse).
	abuse           *abuse.Engine
	rblChecker      *RBLChecker
	rblDecision     RBLDecision
	authVerifier    *authresult.Verifier
	authResults     authresult.Results
	authChecked     bool
	resourceManager *ResourceManager
	// dmarcReports counts DMARC evaluations for aggregate reports; nil when
	// reporting is off.
	dmarcReports *dmarcrpt.Reporter
	// enhancedValidator would be added here if needed

	// Session metadata
	sessionID  string
	remoteAddr string
	startTime  time.Time

	// Thread safety
	mu sync.RWMutex

	// Graceful shutdown
	shutdownCh chan struct{}
	done       chan struct{}
}

// NewSession creates a new SMTP session with modular architecture
// Context parameter is optional for backward compatibility - if nil, context.Background() is used
func NewSession(ctx context.Context, conn net.Conn, config *Config, authenticator Authenticator) *Session {
	// Use provided context or create default for backward compatibility
	if ctx == nil {
		ctx = context.Background()
	}

	// Create session-specific context with timeout
	sessionTimeout := config.Timeouts.SessionTimeout
	if sessionTimeout == 0 {
		// Fallback to prevent immediate timeout when config is not properly initialized
		sessionTimeout = 30 * time.Minute
	}
	sessionCtx, cancel := context.WithTimeout(ctx, sessionTimeout)

	remoteAddr := conn.RemoteAddr().String()
	sessionID := uuid.New().String()
	startTime := time.Now()

	// Create structured logger for the session
	logger := slog.Default().With(
		"component", "smtp-session",
		"remote_addr", remoteAddr,
		"session_id", sessionID,
		"service", "elemta-mta",
	)

	// Create core session
	session := &Session{
		ctx:           sessionCtx,
		cancel:        cancel,
		conn:          conn,
		reader:        bufio.NewReader(conn),
		writer:        bufio.NewWriter(conn),
		config:        config,
		logger:        logger,
		authenticator: authenticator,
		sessionID:     sessionID,
		remoteAddr:    remoteAddr,
		startTime:     startTime,
		shutdownCh:    make(chan struct{}),
		done:          make(chan struct{}),
		// enhancedValidator would be initialized here if needed
	}

	// Initialize modular components
	session.initializeComponents()

	logger.InfoContext(sessionCtx, "New SMTP session created",
		"session_id", sessionID,
		"remote_addr", remoteAddr,
		"hostname", config.Hostname,
		"max_size", config.MaxSize,
	)

	return session
}

// useAuthSecurity makes the session count failed logins against the server's
// shared manager rather than its own, so limits hold across reconnects.
func (s *Session) useAuthSecurity(m *AuthenticationSecurityManager) {
	if m != nil && s.authHandler != nil {
		s.authHandler.securityManager = m
	}
}

// useAbuse reports the session's failed sign-ins to the shared engine.
func (s *Session) useAbuse(e *abuse.Engine) {
	if s.authHandler != nil {
		s.authHandler.abuse = e
	}
}

// initializeComponents initializes all modular components
func (s *Session) initializeComponents() {
	// Create session state manager
	s.state = NewSessionState(s.logger)

	// Create authentication handler
	s.authHandler = NewAuthHandler(s, s.state, s.authenticator, s.conn, s.logger)

	// Create command handler
	s.commandHandler = NewCommandHandler(s, s.state, s.authHandler, s.conn,
		s.config, s.tlsManager, s.logger)

	// Create data handler
	s.dataHandler = NewDataHandler(s, s.state, s.conn, s.reader, s.config,
		s.queueManager, s.scannerManager, s.logger)

	s.logger.DebugContext(context.Background(), "Session components initialized")
}

// upgradeToTLS rebinds the session's buffered reader/writer and all component
// connection references onto the freshly negotiated TLS connection.
//
// This is security-critical: the pre-TLS bufio.Reader is discarded rather than
// reused, so any commands a client pipelined in cleartext together with the
// STARTTLS command are dropped instead of being executed inside the TLS session
// (the STARTTLS command-injection / SMTP-smuggling class, CVE-2011-0411). Reads
// after this point come only from the encrypted stream.
func (s *Session) upgradeToTLS(tlsConn net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.conn = tlsConn
	// Fresh reader/writer over the TLS conn; the old reader's buffered plaintext
	// (anything sent after STARTTLS but before the handshake) is intentionally lost.
	s.reader = bufio.NewReader(tlsConn)
	s.writer = bufio.NewWriter(tlsConn)

	// Repoint components that captured the plaintext conn/reader at construction.
	if s.commandHandler != nil {
		s.commandHandler.conn = tlsConn
	}
	if s.authHandler != nil {
		s.authHandler.conn = tlsConn
	}
	if s.dataHandler != nil {
		s.dataHandler.conn = tlsConn
		s.dataHandler.reader = s.reader
	}
}

// SetTLSManager sets the TLS manager for the session
func (s *Session) SetTLSManager(tlsManager TLSHandler) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.tlsManager = tlsManager
	if s.commandHandler != nil {
		s.commandHandler.tlsManager = tlsManager
	}
}

// SetQueueManager sets the queue manager for the session
func (s *Session) SetQueueManager(queueManager queue.QueueManager) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.queueManager = queueManager
	if s.dataHandler != nil {
		s.dataHandler.queueManager = queueManager
	}
}

// Note: Queue integration is handled by the QueueManager

// SetScannerManager provides the antivirus/antispam scanners used during DATA.
func (s *Session) SetScannerManager(scannerManager *ScannerManager) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.scannerManager = scannerManager
	if s.dataHandler != nil {
		s.dataHandler.scannerManager = scannerManager
	}
}

// SetAccessControl provides the allow/deny lists used at MAIL FROM. The peer
// check happens before a session exists, so only the sender rules are needed
// here.
func (s *Session) SetAccessControl(accessControl *AccessControl) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.accessControl = accessControl
}

// SetRBLChecker provides the DNS blocklists consulted at MAIL FROM.
//
// The check is here rather than at connect so that it overlaps with nothing the
// client is waiting on twice: a peer that connects and never sends MAIL FROM
// costs no DNS query at all, and an authenticated client is exempt by the time
// the check runs. Refusing at connect would spend a lookup on every connection,
// including the submission clients that are exempt anyway.
func (s *Session) SetRBLChecker(checker *RBLChecker) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rblChecker = checker
}

// checkRBL consults the blocklists for this session's peer.
//
// It returns an SMTP error only when the checker is configured to reject.
// Otherwise the decision is kept on the session so the DATA stage can mark the
// message, which is how an operator evaluates a new blocklist before trusting
// it with their mail.
func (s *Session) checkRBL(ctx context.Context) error {
	s.mu.RLock()
	checker := s.rblChecker
	s.mu.RUnlock()

	if !checker.Enabled() {
		return nil
	}
	// Authenticated senders are never blocklisted. They have proved who they
	// are, which is a stronger statement than an address reputation, and the
	// addresses submission clients come from are exactly the residential and
	// mobile ranges blocklists cover.
	// Only on a submission listener, though: a login on the MX port (with
	// mx_auth) leaves it facing the blocklists like any other MX client.
	if s.state.IsAuthenticated() && s.submission {
		return nil
	}

	host, _, err := net.SplitHostPort(s.remoteAddr)
	if err != nil {
		host = s.remoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil
	}

	decision := checker.Check(ctx, ip)
	if !decision.Listed {
		return nil
	}

	s.mu.Lock()
	s.rblDecision = decision
	s.mu.Unlock()

	if !checker.Reject() {
		s.logger.InfoContext(ctx, "Peer is listed on a blocklist; marking the message",
			"event_type", "policy",
			"zone", decision.Zone,
			"code", decision.Code,
			"client_ip", host,
		)
		return nil
	}

	s.logger.WarnContext(ctx, "Peer refused by a blocklist",
		"event_type", "rejection",
		"zone", decision.Zone,
		"code", decision.Code,
		"client_ip", host,
	)
	// 554 rather than 550: this is about the client host, not the address it
	// is trying to send from.
	return fmt.Errorf("554 5.7.1 %s", decision.Message())
}

// takesLogins reports whether the listener this session arrived on accepts
// AUTH: the submission listeners do; the MX listener only with mx_auth. It
// is the one place that decides, for EHLO and AUTH.
func (s *Session) takesLogins() bool {
	return s.submission || (s.config != nil && s.config.MXAuth)
}

// RBLDecision returns what the blocklists said about this session's peer, so
// the DATA stage can mark a message that was allowed through.
func (s *Session) RBLDecision() RBLDecision {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.rblDecision
}

// SetAuthVerifier provides inbound SPF/DKIM/DMARC verification.
func (s *Session) SetAuthVerifier(verifier *authresult.Verifier) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.authVerifier = verifier
}

// VerifyAuthentication checks who the message claims to be from.
//
// Called once the message body is available, because DKIM signs the body: SPF
// and DMARC could be decided at MAIL FROM, but DMARC needs the DKIM outcome to
// know whether an aligned identity passed, so all three happen together here.
//
// Returns a rejection only when the operator has asked for DMARC to be
// enforced. Otherwise the results are recorded, written into a header, and the
// message is accepted — which is what lets an operator see what enforcement
// would have done before turning it on.
func (s *Session) VerifyAuthentication(ctx context.Context, mailFrom string, message []byte) error {
	return s.verifyAuthenticationContent(ctx, mailFrom, message, func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(message)), nil
	})
}

func (s *Session) verifyAuthenticationContent(ctx context.Context, mailFrom string, head []byte, open func() (io.ReadCloser, error)) error {
	s.mu.Lock()
	verifier := s.authVerifier
	s.authResults = authresult.Results{}
	s.authChecked = false
	s.mu.Unlock()
	// A logged-in client submits before outbound DKIM signing, and its peer
	// address is not the domain's public sending IP. Receiver-side checks here
	// would invent failures and can reject valid submissions under DMARC.
	if s.state != nil && s.state.IsAuthenticated() {
		return nil
	}
	if !verifier.Enabled() {
		return nil
	}

	host, _, err := net.SplitHostPort(s.remoteAddr)
	if err != nil {
		host = s.remoteAddr
	}
	clientIP := net.ParseIP(host)

	// A peer in allowed_relays is this installation's own: on a cluster, the
	// mailbox servers handing back sieve redirects, vacation replies and
	// other mail they generate. They send from private addresses that no
	// domain's SPF record lists, so SPF failed every such message, and the
	// failure was this server's own network, not the sender. SPF is skipped
	// for them (no address, so "none"); DKIM, ARC and DMARC still run, so the
	// hop keeps its Authentication-Results header, which ARC sealing on the
	// way out builds on.
	ownRelay := s.commandHandler != nil && s.commandHandler.isRelayAllowed("")
	spfIP := clientIP
	if ownRelay {
		spfIP = nil
	}

	results := verifier.CheckWithOpener(ctx, spfIP, s.state.HeloName(), mailFrom, head, open)
	if ownRelay && results.SPF.Value == "none" {
		results.SPF.Reason = "internal relay (allowed_relays); not checked"
	}
	metrics := GetMetrics()
	metrics.MailAuthResults.WithLabelValues("spf", orMetricNone(results.SPF.Value)).Inc()
	if len(results.DKIM) == 0 {
		metrics.MailAuthResults.WithLabelValues("dkim", "none").Inc()
	} else {
		for _, result := range results.DKIM {
			metrics.MailAuthResults.WithLabelValues("dkim", orMetricNone(result.Value)).Inc()
		}
	}
	metrics.MailAuthResults.WithLabelValues("dmarc", orMetricNone(results.DMARC.Value)).Inc()
	metrics.MailAuthResults.WithLabelValues("arc", orMetricNone(results.ARC.Value)).Inc()
	metrics.MailAuthDisposition.WithLabelValues(orMetricNone(results.Disposition)).Inc()

	s.mu.Lock()
	s.authResults = results
	s.authChecked = true
	reports := s.dmarcReports
	s.mu.Unlock()
	// Not for an internal relay: the message was recorded when it first
	// arrived, and a second record would tell the domain owner a private
	// address of ours sent their mail.
	if reports != nil && !ownRelay {
		// Counted before any rejection below: a report exists to tell the
		// domain owner what was refused in its name.
		if eval, ok := dmarcEvaluation(results, clientIP, mailFrom, head); ok {
			reports.Record(eval)
		}
	}

	// sender_authentication, not authentication: that type is a sign-in (SMTP
	// AUTH, IMAP, the webmail), and these checks of incoming mail were being
	// counted as SMTP sign-ins in the console's Logs tab and the log cluster.
	// dkim beside spf, dmarc and arc: the signature count alone can't say
	// whether any of them verified, so DKIM was the one check of the four a
	// dashboard couldn't show.
	dkimVerdict, dkimDomain := results.DKIMVerdict()
	s.logger.InfoContext(ctx, "Sender authentication checked",
		"event_type", "sender_authentication",
		"client_ip", host,
		"internal_relay", ownRelay,
		"mail_from", mailFrom,
		"spf", results.SPF.Value,
		"dkim", dkimVerdict,
		"dkim_domain", dkimDomain,
		"dkim_signatures", len(results.DKIM),
		"dmarc", results.DMARC.Value,
		"arc", results.ARC.Value,
		"policy", results.Policy,
		"disposition", results.Disposition,
	)

	var localDomains []string
	if s.config != nil {
		localDomains = s.config.LocalDomains
	}
	if err := ownDomainDMARCRefusal(results, localDomains, ownRelay); err != nil {
		s.logger.WarnContext(ctx, "Message refused: claims a local domain and fails its DMARC check",
			"event_type", "rejection",
			"client_ip", host,
			"mail_from", mailFrom,
			"header_from_domain", results.DMARC.Domain,
		)
		return err
	}

	switch results.Disposition {
	case "reject":
		return fmt.Errorf("550 5.7.1 Message rejected by the sending domain's DMARC policy (p=reject)")
	case "quarantine":
		// Quarantine is not a refusal: the sender asked for suspicious mail to
		// be set aside, not bounced. Marking it lets the downstream filter act
		// while the message is still delivered.
		s.logger.InfoContext(ctx, "DMARC policy asks for quarantine; marking rather than refusing",
			"event_type", "sender_authentication")
	}
	return nil
}

func orMetricNone(value string) string {
	if value == "" {
		return "none"
	}
	return value
}

// AuthResults returns what verification found, and whether it ran at all.
func (s *Session) AuthResults() (authresult.Results, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.authResults, s.authChecked
}

// SetResourceManager sets the resource manager for the session
func (s *Session) SetResourceManager(resourceManager *ResourceManager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resourceManager = resourceManager
}

// Handle processes the SMTP session with comprehensive error handling and logging
// Handle processes the SMTP session using the session context
func (s *Session) Handle() error {
	// Use the session context that was created in NewSession
	// This ensures proper context propagation from server → session
	ctx := s.ctx
	// Note: Don't call defer s.cancel() here - session context should remain active
	// for the entire session lifecycle. Context is cancelled in Close() or by server shutdown.

	// Set up panic recovery
	defer func() {
		if r := recover(); r != nil {
			s.logger.ErrorContext(ctx, "Session panic recovered",
				"panic", r,
				"stack", string(debug.Stack()),
			)
		}
		if s.authHandler != nil {
			s.authHandler.clearCredential()
		}
		close(s.done)
	}()

	s.logger.InfoContext(ctx, "Starting SMTP session",
		"hostname", s.config.Hostname,
		"max_size", s.config.MaxSize,
	)

	// Send greeting
	if err := s.sendGreeting(ctx); err != nil {
		s.logger.ErrorContext(ctx, "Failed to send greeting", "error", err)
		return fmt.Errorf("failed to send greeting: %w", err)
	}

	// Main command processing loop
	return s.processCommands(ctx)
}

// sendGreeting sends the initial SMTP greeting
func (s *Session) sendGreeting(ctx context.Context) error {
	greeting := fmt.Sprintf("220 %s ESMTP Elemta MTA ready", s.config.Hostname)

	if err := s.write(greeting); err != nil {
		return fmt.Errorf("failed to write greeting: %w", err)
	}
	if err := s.flush(); err != nil {
		return fmt.Errorf("failed to flush greeting: %w", err)
	}

	s.logger.InfoContext(ctx, "SMTP greeting sent",
		"greeting", greeting,
		"client_ip", s.remoteAddr,
		"server_ip", s.config.Hostname,
		"connection_id", s.sessionID,
	)
	return nil
}

// processCommands processes SMTP commands in the main loop
//
// PIPELINING SUPPORT (RFC 2920):
// Commands are read and processed one at a time from the bufio.Reader.
// After processing each command, responses are buffered (not flushed).
// Responses are flushed only when reader.Buffered() == 0, meaning no
// more pipelined commands are waiting. This batches responses efficiently.
// Special commands (STARTTLS, AUTH, QUIT) flush explicitly before their
// protocol-specific actions that require the client to have seen the response.
func (s *Session) processCommands(ctx context.Context) error {
	firstRead := true
	junk := 0
	for {
		select {
		case <-ctx.Done():
			s.logger.InfoContext(ctx, "Session context cancelled")
			return ctx.Err()
		case <-s.shutdownCh:
			s.logger.InfoContext(ctx, "Session shutdown requested")
			return nil
		default:
			// Continue processing
		}

		// Handle special case for DATA phase - must check BEFORE reading line
		// to prevent consuming message data in the command reader
		if s.state.GetPhase() == PhaseData {
			// Flush any buffered responses (the "354" prompt) before reading data
			if err := s.flush(); err != nil {
				return fmt.Errorf("failed to flush before DATA phase: %w", err)
			}
			if err := s.handleDataPhase(ctx); err != nil {
				s.writeError(ctx, err, "DATA")
				// Flush the error response so the client sees it
				if flushErr := s.flush(); flushErr != nil {
					s.logger.ErrorContext(ctx, "Failed to flush after DATA error", "error", flushErr)
				}

				// If the rejected body could not be drained back to the
				// end-of-data marker, the connection may still be mid-message.
				// Resuming the command loop there would parse message content
				// as SMTP commands, so close the session instead.
				if s.dataHandler.DataSyncLost() {
					s.logger.WarnContext(ctx, "Closing session: could not resynchronise after a rejected message",
						"client", s.remoteAddr)
					return nil
				}

				// Abandon the transaction but keep the session so the client
				// can retry or send QUIT.
				s.state.Reset(ctx)
				continue
			}
			// Send success response
			if writeErr := s.write("250 2.0.0 Message accepted for delivery"); writeErr != nil {
				s.logger.ErrorContext(ctx, "Failed to send message acceptance response",
					"error", writeErr,
					"client", s.remoteAddr)
			}
			if flushErr := s.flush(); flushErr != nil {
				s.logger.ErrorContext(ctx, "Failed to flush after DATA", "error", flushErr)
			}

			// End the transaction but keep the session. Reset returns a greeted
			// client to PhaseMail so it can start another message on the same
			// connection; this used to drop to PhaseInit, which answered the
			// next MAIL FROM with "503 Bad sequence of commands" and broke
			// connection reuse entirely.
			s.state.Reset(ctx)
			continue
		}

		// Reset both read and write deadlines for command processing.
		// The initial conn.SetDeadline(30s) from AcceptConnection only covers
		// the greeting phase. Each command iteration must refresh both deadlines,
		// otherwise the write deadline expires and responses silently fail.
		commandTimeout := 5 * time.Minute
		if s.config.Resources != nil && s.config.Resources.ReadTimeout > 0 {
			commandTimeout = time.Duration(s.config.Resources.ReadTimeout) * time.Second
		}
		if err := s.conn.SetDeadline(time.Now().Add(commandTimeout)); err != nil {
			s.logger.WarnContext(ctx, "Failed to set deadline", "error", err)
		}

		if firstRead {
			firstRead = false
			if s.startsWithTLSHandshake() {
				s.logger.WarnContext(ctx, "Closing session: TLS handshake on a plaintext SMTP port",
					"event_type", "rejection",
					"client", s.remoteAddr,
				)
				return nil
			}
		}

		// Read command line
		commandBytes, err := readBoundedSMTPLine(s.reader, 512)
		if err != nil {
			if errors.Is(err, errSMTPLineTooLong) {
				_ = s.write("500 5.5.2 Command line too long")
				_ = s.flush()
				return nil
			}
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				s.logger.InfoContext(ctx, "Session timeout")
				if writeErr := s.write("421 4.4.2 Timeout"); writeErr != nil {
					s.logger.ErrorContext(ctx, "Failed to send timeout response",
						"error", writeErr,
						"client", s.remoteAddr)
				}
				_ = s.flush()
				return fmt.Errorf("session timeout")
			}

			s.logger.InfoContext(ctx, "Client disconnected", "error", err)
			return nil // Normal disconnection
		}

		// Update activity tracking
		s.state.UpdateActivity(ctx)

		// Process regular commands
		line := string(commandBytes)
		if err := s.commandHandler.ProcessCommand(ctx, line); err != nil {
			if s.writeError(ctx, err, redactCommand(line)) >= maxSessionErrors {
				s.logger.WarnContext(ctx, "Closing session: too many refused commands",
					"event_type", "rejection",
					"client", s.remoteAddr,
					"errors", maxSessionErrors,
				)
				_ = s.write("421 4.7.0 Too many errors, closing connection")
				_ = s.flush()
				return nil
			}

			// A refused BDAT whose chunk could not be consumed leaves the
			// connection somewhere inside that chunk. Reading further commands
			// from it would parse message content as SMTP, so close instead.
			if s.dataHandler.DataSyncLost() {
				s.logger.WarnContext(ctx, "Closing session: could not resynchronise after a refused chunk",
					"client", s.remoteAddr)
				_ = s.flush()
				return nil
			}

			// Check for QUIT command
			if s.state.GetPhase() == PhaseQuit {
				s.logger.InfoContext(ctx, "Session terminated by client")
				return nil
			}
		} else {
			// Check for QUIT command after successful command processing
			if s.state.GetPhase() == PhaseQuit {
				s.logger.InfoContext(ctx, "Session terminated by client")
				return nil
			}
			if isJunkCommand(line) {
				junk++
				if junk > maxJunkCommands &&
					s.state.AddError(ctx, errTooManyJunkCommands) >= maxSessionErrors {
					s.logger.WarnContext(ctx, "Closing session: too many commands that do nothing",
						"event_type", "rejection",
						"client", s.remoteAddr,
						"commands", junk,
					)
					_ = s.write("421 4.7.0 Too many errors, closing connection")
					_ = s.flush()
					return nil
				}
			}
		}

		// Flush responses if no more pipelined commands waiting (RFC 2920)
		if s.reader.Buffered() == 0 {
			if err := s.flush(); err != nil {
				s.logger.ErrorContext(ctx, "Failed to flush response", "error", err)
				return fmt.Errorf("failed to flush: %w", err)
			}
		}
	}
}

// startsWithTLSHandshake reports whether the client's first bytes are a TLS
// handshake record (content type 0x16, protocol major version 3), which no
// SMTP command can begin with. Clients that expect implicit TLS, and scanners
// trying it, send a ClientHello and then wait for the server's reply. A short
// ClientHello has no line feed, so the line reader would wait with them until
// the command timeout; a long one would be refused line by line as garbage.
// Neither will ever speak SMTP on this connection, so it is closed at once.
//
// It only peeks: on a read error or a normal command the bytes stay buffered,
// and the line reader sees them, and reports the error, as before.
func (s *Session) startsWithTLSHandshake() bool {
	b, err := s.reader.Peek(2)
	return err == nil && b[0] == 0x16 && b[1] == 0x03
}

// handleDataPhase handles the DATA phase of message transmission
func (s *Session) handleDataPhase(ctx context.Context) error {
	startTime := time.Now()

	s.logger.InfoContext(ctx, "Entering DATA phase",
		"mail_from", s.state.GetMailFrom(),
		"recipients", s.state.GetRecipientCount(),
	)

	// Read message data into a spool: small messages stay in memory, larger
	// ones spill to a file so that the size the server accepts is not bounded
	// by what it can afford to hold per connection.
	spool, err := s.dataHandler.ReadData(ctx)
	if err != nil {
		s.logger.ErrorContext(ctx, "Failed to read message data", "error", err)
		return err
	}
	// The spool owns a temp file. This defer is the only thing standing between
	// a rejected or failed message and an orphaned file in the queue directory,
	// so it covers every path out of here including panics.
	defer func() {
		if closeErr := spool.Close(); closeErr != nil {
			s.logger.WarnContext(ctx, "Failed to release message spool", "error", closeErr)
		}
	}()

	// Process the complete message
	if err := s.dataHandler.ProcessMessage(ctx, spool); err != nil {
		s.logger.ErrorContext(ctx, "Message processing failed", "error", err)
		return err
	}

	s.logger.InfoContext(ctx, "message_received",
		"event_type", "message_received",
		"from_envelope", s.state.GetMailFrom(),
		"to_envelope", s.state.GetRecipients(),
		"message_size", spool.Size(),
		"spooled_to_disk", spool.OnDisk(),
		"recipient_count", s.state.GetRecipientCount(),
		"client_ip", s.remoteAddr,
		"server_ip", s.config.Hostname,
		"connection_id", s.sessionID,
		"authenticated", s.state.IsAuthenticated(),
		"username", s.state.GetUsername(),
		"tls_active", s.state.IsTLSActive(),
		"processing_time_ms", time.Since(startTime).Milliseconds(),
	)

	return nil
}

// write buffers a response to the client without flushing (thread-safe).
// Responses are flushed to the network by calling flush(), which happens
// automatically in processCommands when no more pipelined commands are
// waiting (reader.Buffered() == 0), or explicitly for commands that
// require the client to see the response before proceeding (STARTTLS,
// AUTH, QUIT, DATA).
func (s *Session) write(msg string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.writer.WriteString(msg + "\r\n"); err != nil {
		return fmt.Errorf("failed to write message: %w", err)
	}

	// Update traffic statistics
	s.state.AddBytesSent(context.Background(), int64(len(msg)+2))

	return nil
}

// flush flushes buffered responses to the client (thread-safe).
func (s *Session) flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writer.Flush()
}

// writeWithLog writes a response with logging (thread-safe)
func (s *Session) writeWithLog(msg string) {
	if err := s.write(msg); err != nil {
		s.logger.ErrorContext(context.Background(), "Failed to write response",
			"message", msg,
			"error", err,
		)
	} else {
		s.logger.DebugContext(context.Background(), "Response sent", "message", msg)
	}
}

// maxSessionErrors is how many refusals one session may collect before it is
// closed. A client that is speaking SMTP rarely gets near it; a scanner
// writing binary at the port would otherwise be answered line by line until
// the idle timeout. 20 matches Postfix's smtpd_hard_error_limit, so senders
// that cope with Postfix cope with this.
const maxSessionErrors = 20

// maxJunkCommands is how many commands that move nothing forward (NOOP,
// RSET, VRFY, EXPN, HELP) a session may send before each further one counts
// towards maxSessionErrors. They always succeed, so the error limit alone
// never ends a client looping on them, and the session timeout lets that
// run for half an hour. A plain cap on all commands would instead cut off a
// busy relay sending many messages on one connection. 100 matches Postfix's
// smtpd_junk_command_limit.
const maxJunkCommands = 100

var errTooManyJunkCommands = errors.New("too many NOOP/RSET/VRFY/EXPN/HELP commands")

// isJunkCommand reports whether line is one of the commands maxJunkCommands
// counts.
func isJunkCommand(line string) bool {
	verb, _, _ := strings.Cut(strings.TrimSpace(line), " ")
	switch strings.ToUpper(verb) {
	case "NOOP", "RSET", "VRFY", "EXPN", "HELP":
		return true
	}
	return false
}

// writeError sends err to the client, logs it once and records it against the
// session, returning the session's refusal count. command is the redacted
// command that was refused, for the log.
//
// A refusal with an SMTP code is the client's problem and logs at WARN, like
// the server's other rejections. Anything else is a fault on this side: the
// client gets a generic 451 and the detail is logged at ERROR.
func (s *Session) writeError(ctx context.Context, err error, command string) int {
	errorMsg := err.Error()

	if len(errorMsg) >= 3 && errorMsg[0] >= '4' && errorMsg[0] <= '5' {
		eventType := "rejection"
		if errorMsg[0] == '4' {
			eventType = "tempfail"
		}
		s.logger.WarnContext(ctx, "SMTP command refused",
			"event_type", eventType,
			"command", command,
			"response", errorMsg,
			"phase", s.state.GetPhase().String(),
			"authenticated", s.state.IsAuthenticated(),
			"username", s.state.GetUsername(),
		)
		_ = s.write(errorMsg) // Intentionally ignore error in error handling
	} else {
		s.logger.ErrorContext(ctx, "SMTP command failed",
			"event_type", "tempfail",
			"command", command,
			"error", err,
		)
		s.writeWithLog("451 4.3.0 Internal server error")
	}

	return s.state.AddError(ctx, err)
}

// Close gracefully closes the session
func (s *Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Cancel session context to stop any ongoing operations
	s.cancel()

	// Signal shutdown
	select {
	case <-s.shutdownCh:
		// Already shutting down
	default:
		close(s.shutdownCh)
	}

	// Wait for session to complete (with timeout)
	select {
	case <-s.done:
		// Session completed
	case <-time.After(5 * time.Second):
		s.logger.WarnContext(s.ctx, "Session close timeout")
	}

	// Close connection
	if err := s.conn.Close(); err != nil {
		s.logger.WarnContext(s.ctx, "Failed to close connection", "error", err)
		return err
	}

	// Log session summary
	s.logSessionSummary()

	return nil
}

// logSessionSummary logs a summary of the session
func (s *Session) logSessionSummary() {
	duration := time.Since(s.startTime)
	snapshot := s.state.GetStateSnapshot()
	sent, received := s.state.GetTrafficStats()

	s.logger.InfoContext(context.Background(), "Session completed",
		"duration", duration,
		"messages_processed", s.state.GetMessageCount(),
		"bytes_sent", sent,
		"bytes_received", received,
		"auth_attempts", s.state.GetAuthAttempts(),
		"authenticated", s.state.IsAuthenticated(),
		"username", s.state.GetUsername(),
		"final_phase", s.state.GetPhase().String(),
		"errors", len(s.state.GetErrors()),
		"state_snapshot", snapshot,
	)
}

// GetSessionID returns the session ID
func (s *Session) GetSessionID() string {
	return s.sessionID
}

// GetRemoteAddr returns the remote address
func (s *Session) GetRemoteAddr() string {
	return s.remoteAddr
}

// GetStartTime returns the session start time
func (s *Session) GetStartTime() time.Time {
	return s.startTime
}

// GetState returns the session state (read-only access)
func (s *Session) GetState() *SessionState {
	return s.state
}

// IsAuthenticated returns whether the session is authenticated
func (s *Session) IsAuthenticated() bool {
	return s.state.IsAuthenticated()
}

// GetUsername returns the authenticated username
func (s *Session) GetUsername() string {
	return s.state.GetUsername()
}

// GetPhase returns the current SMTP phase
func (s *Session) GetPhase() SMTPPhase {
	return s.state.GetPhase()
}

// GetDuration returns the session duration
func (s *Session) GetDuration() time.Duration {
	return s.state.GetSessionDuration()
}

// GetIdleTime returns the idle time since last activity
func (s *Session) GetIdleTime() time.Duration {
	return s.state.GetIdleTime()
}

// GetMessageCount returns the number of messages processed
func (s *Session) GetMessageCount() int64 {
	return s.state.GetMessageCount()
}

// GetTrafficStats returns traffic statistics
func (s *Session) GetTrafficStats() (sent int64, received int64) {
	return s.state.GetTrafficStats()
}

// GetErrors returns session errors
func (s *Session) GetErrors() []error {
	return s.state.GetErrors()
}

// GetStateSnapshot returns a snapshot of the session state
func (s *Session) GetStateSnapshot() map[string]interface{} {
	snapshot := s.state.GetStateSnapshot()
	snapshot["session_id"] = s.sessionID
	snapshot["remote_addr"] = s.remoteAddr
	snapshot["start_time"] = s.startTime
	return snapshot
}

// Cleanup performs session cleanup
func (s *Session) Cleanup(ctx context.Context) {
	s.logger.DebugContext(ctx, "Performing session cleanup")

	// Cleanup authentication handler
	if s.authHandler != nil {
		s.authHandler.Cleanup(ctx)
	}

	// Additional cleanup tasks can be added here
	s.logger.DebugContext(ctx, "Session cleanup completed")
}
