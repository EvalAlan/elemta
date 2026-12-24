package smtp

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/EvalAlan/elemta/internal/abuse"
)

type revocableAuthenticator struct{ allowed *bool }

func (a revocableAuthenticator) Authenticate(context.Context, string, string) (bool, error) {
	return *a.allowed, nil
}
func (a revocableAuthenticator) AuthenticateFrom(ctx context.Context, _, _ string, _ net.IP) (bool, error) {
	if *a.allowed {
		noteAppPassword(ctx)
	}
	return *a.allowed, nil
}
func (revocableAuthenticator) IsEnabled() bool  { return true }
func (revocableAuthenticator) IsRequired() bool { return true }
func (revocableAuthenticator) GetSupportedMethods() []AuthMethod {
	return []AuthMethod{AuthMethodPlain}
}

func TestRevokedSMTPAuthStopsNewMailOnExistingSession(t *testing.T) {
	ctx := t.Context()
	allowed := true
	cfg := &Config{Auth: &AuthConfig{Enabled: true, Required: true, AllowPlaintextAuth: true}}
	ah := authHandlerFrom(t, "203.0.113.9", cfg, nil)
	ah.authenticator = revocableAuthenticator{allowed: &allowed}
	ah.abuse = abuse.New("test", "", nil)
	ah.sessionStateMachine = nil
	ah.session.writer = bufio.NewWriter(io.Discard)
	ah.session.state = ah.state
	if err := ah.performAuthentication(ctx, "alice@example.com", "app-password", AuthMethodPlain); err != nil {
		t.Fatalf("initial authentication: %v", err)
	}
	ah.session.submission = true
	ch := &CommandHandler{session: ah.session, state: ah.state, authHandler: ah, conn: ah.conn, config: cfg, logger: ah.logger}
	if err := ch.checkSubmissionSender(ctx); err != nil {
		t.Fatalf("valid credential refused: %v", err)
	}
	allowed = false
	ah.lastValidated = time.Now().Add(-smtpAuthRecheckInterval)
	if err := ch.checkSubmissionSender(ctx); err == nil || !strings.HasPrefix(err.Error(), "535 ") {
		t.Fatalf("revoked credential still authorized new mail: %v", err)
	}
	if ah.state.IsAuthenticated() {
		t.Fatal("revoked authentication remained in session state")
	}
	if err := ch.checkSubmissionSender(context.Background()); err == nil {
		t.Fatal("submission accepted without new authentication")
	}
	ah.state.SetAuthenticated(ctx, true, "alice@example.com")
	if err := ch.checkSubmissionSender(ctx); err == nil || ah.state.IsAuthenticated() {
		t.Fatalf("authentication without a current credential was accepted: %v", err)
	}
}
