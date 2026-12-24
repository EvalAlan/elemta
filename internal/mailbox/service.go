package mailbox

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/EvalAlan/elemta/internal/abuse"
	"github.com/EvalAlan/elemta/internal/antispam"
	"github.com/EvalAlan/elemta/internal/proxyproto"
	"github.com/EvalAlan/elemta/internal/srs"
	"github.com/EvalAlan/elemta/internal/tlssni"

	"github.com/EvalAlan/elemta/internal/imapfork/imapserver"
	"github.com/EvalAlan/elemta/internal/mailpolicy"
	"github.com/emersion/go-imap/v2"
	smtp "github.com/emersion/go-smtp"
)

type Service struct {
	receiveSlots chan struct{}
	// abuse limits and blocks clients on the public listeners, with the rest
	// of the platform (internal/abuse).
	abuse *abuse.Engine
	// srs rewrites the sender of forwarded mail; nil is off (internal/srs).
	srs    *srs.Rewriter
	cfg    Config
	engine *Engine
	// spamLearner teaches Rspamd from Junk moves; nil while that is off.
	spamLearner  spamLearner
	auth         Authenticator
	log          *slog.Logger
	imap         *imapserver.Server
	imapStartTLS *imapserver.Server
	// internalNets may use the account-security API (security_api.go).
	internalNets []*net.IPNet
	// adminToken guards the admin API (admin_api.go); empty turns it off.
	adminToken string
	lmtp       *smtp.Server
	sieve      sieveCache
	// A short interval bounds access after a password or filter-policy change.
	sieveRecheckInterval time.Duration
	tlsConfig            *tls.Config
	http                 *http.Server
	dir                  directoryCache
	dirMail              directoryMail
	// push sends notifications to browsers (push.go); nil when off.
	push *pusher
	// dmarc reads the reports mailed to registered addresses (dmarc.go).
	dmarc *dmarcIngest
	// folders wakes idle IMAP sessions when their folder changes (notify.go).
	folders *folderHub
	// cells says where mailboxes are placed, when this is one cell of
	// several (cells.go).
	cells  placer
	ctx    context.Context
	cancel context.CancelFunc
}

func Open(ctx context.Context, c Config, log *slog.Logger) (*Service, error) {
	c = c.WithDefaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if os.Getenv(c.Auth.BindDNEnv) == "" || os.Getenv(c.Auth.BindPasswordEnv) == "" {
		return nil, errors.New("mailbox LDAP service credentials are required")
	}
	db, err := sql.Open("postgres", os.Getenv(c.Metadata.DSNEnv))
	if err != nil {
		return nil, errors.New("invalid mailbox database configuration")
	}
	db.SetMaxOpenConns(c.Metadata.MaxConnections)
	db.SetMaxIdleConns(c.Metadata.MaxConnections / 2)
	db.SetConnMaxLifetime(30 * time.Minute)
	var bodies BodyStore
	switch c.Bodies.Driver {
	case "file":
		bodies, err = NewFileBodies(c.Bodies.Root)
	case "s3":
		bodies, err = NewS3Bodies(c.Bodies)
	}
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	bodyKeys, err := parseBodyKeys(os.Getenv(c.Bodies.KeysEnv))
	if err != nil {
		_ = bodies.Close()
		_ = db.Close()
		return nil, err
	}
	if len(bodyKeys) > 0 {
		bodies = &encryptedBodies{BodyStore: bodies, keys: bodyKeys}
	}
	bodies = &compressedBodies{BodyStore: bodies, compress: c.Bodies.Compression == CompressionZstd}
	engine, err := NewEngine(ctx, db, bodies, c)
	if err != nil {
		_ = bodies.Close()
		_ = db.Close()
		return nil, fmt.Errorf("mailbox initialization: %w", err)
	}
	if err := engine.checkBodyKeys(ctx, bodyKeys); err != nil {
		_ = bodies.Close()
		_ = db.Close()
		return nil, fmt.Errorf("mailbox initialization: %w", err)
	}
	srv, err := newService(c, engine, domainStatusAuth{NewLDAPAuth(c.Auth), engine}, log)
	if err != nil {
		_ = bodies.Close()
		_ = db.Close()
	}
	return srv, err
}
func newService(c Config, e *Engine, auth Authenticator, log *slog.Logger) (*Service, error) {
	if log == nil {
		log = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Service{receiveSlots: make(chan struct{}, c.Limits.MaxConcurrentBodies), cfg: c, engine: e, auth: auth, log: log, ctx: ctx, cancel: cancel, adminToken: os.Getenv(c.Admin.TokenEnv), abuse: abuse.New("mailbox", os.Getenv("VALKEY_ADDR"), log), sieveRecheckInterval: 30 * time.Second}
	if !c.Push.Disabled {
		s.push = newPusher(ctx, e, log)
	}
	s.folders = newFolderHub(log)
	s.dmarc = newDMARCIngest(e, log)
	if c.Cell.Name != "" {
		if dir, ok := s.Placement(); ok {
			s.cells = dir
		}
		e.placed = s.inCell
	}
	s.srs = srs.FromEnv()
	if s.mailDirectory() != nil {
		e.directoryClasses = s.directoryClasses
	}
	if pw := os.Getenv(c.SpamLearning.PasswordEnv); c.SpamLearning.RspamdURL != "" && pw != "" {
		s.spamLearner = antispam.NewLearner(c.SpamLearning.RspamdURL, pw)
		e.spamLearnPerDay = c.SpamLearning.MaxPerDay
	} else if c.SpamLearning.RspamdURL != "" {
		// Said out loud: otherwise Junk moves just never teach anything,
		// and nothing anywhere looks wrong.
		log.Warn("spam learning is off: the variable named by spam_learning.password_env is empty")
	}
	var tlsConfig *tls.Config
	if c.Server.TLSCert != "" {
		certs, err := newCertReloader(c.Server.TLSCert, c.Server.TLSKey)
		if err != nil {
			cancel()
			return nil, err
		}
		getCert := certs.GetCertificate
		if c.Server.TLSSNIDir != "" {
			getCert = tlssni.New(c.Server.TLSSNIDir, func(format string, args ...any) { log.Info(fmt.Sprintf(format, args...)) }).Wrap(getCert)
		}
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: getCert, CipherSuites: tls12Suites}
	}
	s.tlsConfig = tlsConfig
	for _, cidr := range c.Server.LMTPAllowedNetworks {
		if _, network, err := net.ParseCIDR(cidr); err == nil {
			s.internalNets = append(s.internalNets, network)
		}
	}
	caps := imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapNamespace: {}, imap.CapUIDPlus: {}, imap.CapMove: {}, imap.CapIdle: {}, imap.CapListExtended: {}, imap.CapListStatus: {}, imap.CapSpecialUse: {}, imap.CapESearch: {}, imap.CapStatusSize: {}, imap.CapUnselect: {}}
	// This server takes both the internal listener the webmail uses and
	// the implicit-TLS listener (993). Only the latter faces mail apps, and
	// it is the one whose connections are TLS from the first byte.
	s.imap = imapserver.New(&imapserver.Options{Caps: caps, TLSConfig: tlsConfig, InsecureAuth: c.Server.AllowPlaintextAuth, NewSession: func(conn *imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
		_, public := conn.NetConn().(*tls.Conn)
		ctx, cancel := context.WithCancel(s.ctx)
		return &imapSession{service: s, ctx: ctx, cancel: cancel, public: public, conn: conn.NetConn()}, nil, nil
	}})
	s.imapStartTLS = imapserver.New(&imapserver.Options{Caps: caps, TLSConfig: tlsConfig, InsecureAuth: false, NewSession: func(conn *imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
		ctx, cancel := context.WithCancel(s.ctx)
		return &imapSession{service: s, ctx: ctx, cancel: cancel, public: true, conn: conn.NetConn()}, nil, nil
	}})

	s.lmtp = smtp.NewServer(smtp.BackendFunc(func(conn *smtp.Conn) (smtp.Session, error) {
		host, _, err := net.SplitHostPort(conn.Conn().RemoteAddr().String())
		if err != nil {
			return nil, err
		}
		ip := net.ParseIP(host)
		allowed := false
		for _, cidr := range c.Server.LMTPAllowedNetworks {
			_, network, _ := net.ParseCIDR(cidr)
			if network != nil && network.Contains(ip) {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, &smtp.SMTPError{Code: 550, Message: "Untrusted delivery peer"}
		}
		return &lmtpSession{service: s, conn: conn}, nil
	}))
	s.lmtp.LMTP = true
	s.lmtp.Domain = "mailbox.elemta"
	s.lmtp.MaxMessageBytes = e.MaxBytes
	// RFC 5321 caps lines at 998 octets, but real mail breaks that (long
	// unwrapped HTML, careless senders) and the MTA has already accepted
	// it. Refusing it here would bounce mail permanently that other
	// mailbox servers deliver, so only the message size limit applies.
	s.lmtp.MaxLineLength = int(min(e.MaxBytes, 1<<30))
	s.lmtp.MaxRecipients = 100
	s.lmtp.ReadTimeout = time.Minute
	s.lmtp.WriteTimeout = time.Minute
	s.lmtp.TLSConfig = tlsConfig
	s.lmtp.EnableDSN = true
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := s.engine.Ready(ctx); err != nil {
			http.Error(w, "mailbox dependencies unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	s.securityAPI(mux)
	s.adminAPI(mux)
	// The write timeout allows for an admin purge of a large mailbox; the
	// other handlers bound their own work to a few seconds.
	s.http = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 2 * time.Minute, IdleTimeout: 30 * time.Second}
	return s, nil
}
func (s *Service) Run(ctx context.Context) error {
	var listeners []net.Listener
	for _, addr := range []string{s.cfg.Server.IMAPListen, s.cfg.Server.LMTPListen, s.cfg.Server.HTTPListen} {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			for _, old := range listeners {
				_ = old.Close()
			}
			return err
		}
		listeners = append(listeners, ln)
	}
	go s.abuse.Run(s.ctx)
	slots := make(chan struct{}, s.cfg.Limits.MaxConnections)
	errs := make(chan error, 7)
	var wg sync.WaitGroup
	start := func(fn func() error) { wg.Add(1); go func() { defer wg.Done(); errs <- fn() }() }
	// Taken out first: listeners grows below while these goroutines run.
	imapLn, lmtpLn, httpLn := listeners[0], listeners[1], listeners[2]
	start(func() error { return s.imap.Serve(&limitedListener{Listener: imapLn, slots: slots}) })
	start(func() error { return s.lmtp.Serve(&limitedListener{Listener: lmtpLn, slots: slots}) })
	start(func() error { return s.http.Serve(httpLn) })
	for _, endpoint := range []struct {
		addr     string
		serve    func(net.Listener) error
		protocol string
	}{
		{s.cfg.Server.IMAPStartTLSListen, s.imapStartTLS.Serve, abuse.ProtocolIMAP},
		{s.cfg.Server.POP3Listen, s.servePOP3, abuse.ProtocolPOP3},
	} {
		if endpoint.addr == "" {
			continue
		}
		ln, err := s.publicListen(endpoint.addr, endpoint.protocol)
		if err != nil {
			s.cancel()
			_ = s.imap.Close()
			_ = s.imapStartTLS.Close()
			_ = s.lmtp.Close()
			_ = s.http.Close()
			for _, l := range listeners {
				_ = l.Close()
			}
			wg.Wait()
			return err
		}
		listeners = append(listeners, ln)
		serve := endpoint.serve
		start(func() error { return serve(&limitedListener{Listener: ln, slots: slots}) })
	}

	if s.cfg.Server.IMAPSListen != "" && s.tlsConfig != nil {
		// Implicit TLS (port 993), which most clients default to. TLS wraps
		// the connection limiter, so the IMAP server sees a *tls.Conn and
		// knows the session is encrypted.
		ln, err := s.publicListen(s.cfg.Server.IMAPSListen, abuse.ProtocolIMAP)
		if err != nil {
			s.cancel()
			for _, l := range listeners {
				_ = l.Close()
			}
			wg.Wait()
			return err
		}
		listeners = append(listeners, ln)
		start(func() error {
			return s.imap.Serve(tls.NewListener(&limitedListener{Listener: ln, slots: slots}, s.tlsConfig))
		})
	}
	if s.cfg.Sieve.Listen != "" {
		ln, err := s.publicListen(s.cfg.Sieve.Listen, abuse.ProtocolSieve)
		if err != nil {
			s.cancel()
			for _, l := range listeners {
				_ = l.Close()
			}
			wg.Wait()
			return err
		}
		listeners = append(listeners, ln)
		start(func() error { return s.serveManageSieve(&limitedListener{Listener: ln, slots: slots}, s.tlsConfig) })
	}
	if s.spamLearner != nil {
		wg.Add(1)
		go func() { defer wg.Done(); s.runSpamLearning() }()
	}
	if s.push != nil {
		wg.Add(1)
		go func() { defer wg.Done(); s.push.run(s.ctx) }()
	}
	wg.Add(1)
	go func() { defer wg.Done(); s.runScheduled(s.ctx) }()
	wg.Add(1)
	go func() { defer wg.Done(); s.dmarc.run(s.ctx) }()
	wg.Add(1)
	go func() { defer wg.Done(); s.folders.run(s.ctx, s.metadataDSN()) }()
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		var lastRetention time.Time
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
				if _, err := s.collect(ctx); err != nil && ctx.Err() == nil {
					s.log.Warn("mailbox cleanup failed", "error", err)
				}
				_, _ = s.engine.DB.ExecContext(ctx, `DELETE FROM mailbox_auth_failures WHERE expires<now()`)
				if h := s.cfg.Maintenance.JournalRetentionHours; h > 0 {
					if _, err := s.engine.CompactChanges(ctx, time.Duration(h)*time.Hour); err != nil && ctx.Err() == nil {
						s.log.Warn("mailbox journal compaction failed", "error", err)
					}
				}
				// Retention once an hour, on whichever replica takes the lock.
				if time.Since(lastRetention) >= time.Hour {
					lastRetention = time.Now()
					if rep, err := s.engine.Retention(ctx, time.Now()); err != nil && ctx.Err() == nil {
						s.log.Warn("mailbox retention failed", "error", err)
					} else if rep.Deleted > 0 {
						s.log.Info("mailbox retention", "accounts", rep.Accounts, "deleted", rep.Deleted)
					}
					if err := s.engine.deleteOldDMARC(ctx, time.Now()); err != nil && ctx.Err() == nil {
						s.log.Warn("DMARC report cleanup failed", "error", err)
					}
				}
				// Every replica runs this; summaries are idempotent, so overlap
				// only costs a duplicate parse.
				if n := s.cfg.Maintenance.BackfillBatch; n > 0 {
					if done, err := s.engine.Backfill(ctx, n); err != nil && ctx.Err() == nil {
						s.log.Warn("mailbox summary backfill failed", "error", err)
					} else if done > 0 {
						s.log.Info("mailbox summaries backfilled", "count", done)
					}
					// Filled from the stored header block, without reading
					// bodies, so a larger batch costs about the same.
					if done, err := s.engine.BackfillIDHeaders(ctx, n*10); err != nil && ctx.Err() == nil {
						s.log.Warn("mailbox Message-ID index backfill failed", "error", err)
					} else if done > 0 {
						s.log.Info("mailbox Message-ID index backfilled", "count", done)
					}
				}
				cancel()
			}
		}
	}()
	s.log.Info("mailbox service listening", "imap", listeners[0].Addr(), "lmtp", listeners[1].Addr(), "health", listeners[2].Addr(), "bodies", s.cfg.Bodies.Driver)
	var err error
	select {
	case <-ctx.Done():
	case err = <-errs:
	}
	s.cancel()
	_ = s.imap.Close()
	_ = s.imapStartTLS.Close()
	_ = s.lmtp.Close()
	_ = s.http.Close()
	for _, ln := range listeners {
		_ = ln.Close()
	}
	wg.Wait()
	return err
}
func (s *Service) collect(ctx context.Context) (int, error) {
	if !s.cfg.Maintenance.GarbageCollection {
		return 0, nil
	}
	return s.engine.GC(ctx)
}

// metadataDSN is the connection string of the service's own database.
func (s *Service) metadataDSN() string { return os.Getenv(s.cfg.Metadata.DSNEnv) }

func (s *Service) Close() error {
	s.cancel()
	return errors.Join(s.engine.DB.Close(), s.engine.Bodies.Close())
}
func (s *Service) Engine() *Engine { return s.engine }

type limitedListener struct {
	net.Listener
	slots chan struct{}
}
type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error { err := c.Conn.Close(); c.once.Do(c.release); return err }
func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &limitedConn{Conn: c, release: func() { <-l.slots }}, nil
		default:
			_ = c.Close()
		}
	}
}

// loginFailureLimit is how many failures in the window a client gets for one
// account, and the count at which an account alone is reported as under attack.
const loginFailureLimit = 20

func loginKey(user string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(user))))
	return hex.EncodeToString(sum[:])
}

// loginFailureKey is what a client's failures for one account count against.
func loginFailureKey(user, client string) string { return user + "\x00" + client }

// clientKey is a remote address as the failure limit counts it. An IPv6 client
// is its /64: one network holds all of it, so counting single addresses would
// give an attacker as many tries as they cared to rotate through.
func clientKey(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String()
	}
	return ip.String()
}

func (s *Service) allowLogin(key string) (bool, error) {
	ctx, cancel := context.WithTimeout(s.ctx, 3*time.Second)
	defer cancel()
	var blocked bool
	err := s.engine.DB.QueryRowContext(ctx, `SELECT attempts>=$2 AND expires>now() FROM mailbox_auth_failures WHERE key=$1`, loginKey(key), loginFailureLimit).Scan(&blocked)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return !blocked, nil
}

// failLogin counts a failure and returns the count so far in its window.
func (s *Service) failLogin(key string) int {
	ctx, cancel := context.WithTimeout(s.ctx, 3*time.Second)
	defer cancel()
	var attempts int
	_ = s.engine.DB.QueryRowContext(ctx, `INSERT INTO mailbox_auth_failures(key) VALUES($1) ON CONFLICT(key) DO UPDATE SET attempts=CASE WHEN mailbox_auth_failures.expires<now() THEN 1 ELSE mailbox_auth_failures.attempts+1 END,expires=CASE WHEN mailbox_auth_failures.expires<now() THEN now()+interval '15 minutes' ELSE mailbox_auth_failures.expires END RETURNING attempts`, loginKey(key)).Scan(&attempts)
	return attempts
}

// sourceKey marks a context with the protocol signing in.
type sourceKey struct{}

// withLoginSource names the protocol a sign-in came through, for the console's
// graphs and metrics. It travels in the context so the many paths between a
// protocol and recordLoginFailure needn't each carry it.
func withLoginSource(ctx context.Context, source string) context.Context {
	return context.WithValue(ctx, sourceKey{}, source)
}

func loginSource(ctx context.Context) string {
	if source, _ := ctx.Value(sourceKey{}).(string); source != "" {
		return source
	}
	return "mailbox"
}

// recordLoginFailure counts a failure against the client, which is what
// blocks, and against the account, which only reports. Many clients guessing
// at one account aren't stopped here, because stopping them by account is what
// would hand them a way to lock the user out.
func (s *Service) recordLoginFailure(ctx context.Context, user, client string) {
	if client != "" {
		s.failLogin(loginFailureKey(user, client))
		s.abuse.Failure(s.ctx, client, loginSource(ctx), user)
	}
	if s.failLogin(user) == loginFailureLimit {
		s.log.Warn("mailbox: many failed sign-ins for one account", "user", user)
	}
}

type lmtpSession struct {
	conn       *smtp.Conn
	service    *Service
	recipients []Account
	addresses  []string
	// lists holds, for each recipient, the list address it resolved to, or
	// "" for an account (routing.go).
	lists []string
	token string
	from  string
}

func (l *lmtpSession) Reset() {
	l.recipients, l.addresses, l.lists, l.token, l.from = nil, nil, nil, "", ""
}
func (l *lmtpSession) Logout() error { l.Reset(); return nil }
func (l *lmtpSession) Mail(from string, options *smtp.MailOptions) error {
	if !l.service.cfg.Server.AllowPlaintextAuth {
		if _, secure := l.conn.TLSConnectionState(); !secure {
			return &smtp.SMTPError{Code: 530, Message: "STARTTLS required"}
		}
	}
	l.Reset()
	l.token = options.EnvelopeID
	l.from = from
	return nil
}
func (l *lmtpSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	ctx, cancel := context.WithTimeout(l.service.ctx, 10*time.Second)
	defer cancel()
	r, err := l.service.resolveRecipient(ctx, to)
	if errors.Is(err, ErrCredentials) {
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "Unknown recipient"}
	}
	if err != nil {
		return &smtp.SMTPError{Code: 451, Message: "Directory unavailable"}
	}
	if r.list != "" {
		// Who may post is checked with the message (deliverList): the
		// MTA's recipient check asks with a null sender, so the real one
		// isn't known yet.
		l.recipients = append(l.recipients, Account{})
		l.addresses = append(l.addresses, to)
		l.lists = append(l.lists, r.list)
		return nil
	}
	a := r.account
	if err = l.service.applyPolicy(ctx, &a); err != nil {
		return &smtp.SMTPError{Code: 451, Message: "Mailbox unavailable"}
	}
	if err = l.service.engine.EnsureAccount(ctx, a); err != nil {
		return &smtp.SMTPError{Code: 451, Message: "Mailbox unavailable"}
	}
	l.recipients = append(l.recipients, a)
	l.addresses = append(l.addresses, to)
	l.lists = append(l.lists, "")
	return nil
}
func (l *lmtpSession) Data(_ io.Reader) error {
	return &smtp.SMTPError{Code: 451, Message: "LMTP delivery required"}
}
func (l *lmtpSession) LMTPData(r io.Reader, status smtp.StatusCollector) error {
	release, err := l.service.receiveSlot(l.service.ctx)
	if err != nil {
		return err
	}
	defer release()

	raw, err := readBounded(r, l.service.engine.MaxBytes)
	if errors.Is(err, ErrTooLarge) {
		return &smtp.SMTPError{Code: 552, EnhancedCode: smtp.EnhancedCode{5, 3, 4}, Message: "Message exceeds limit"}
	}
	if err != nil {
		// A broken read is the connection's fault, not the message's.
		return &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "Message not received completely; try again"}
	}
	// By the address it was sent to, before lists, forwarding and filters.
	for _, address := range l.addresses {
		l.service.dmarc.observe(address, raw)
	}
	largestAttachment := int64(-1) // measured once, if a recipient limits it
	for i, a := range l.recipients {
		if l.lists[i] != "" {
			ctx, cancel := context.WithTimeout(l.service.ctx, 2*time.Minute)
			token := l.token
			if token != "" {
				digest := sha256.Sum256([]byte(token + "\x00" + strings.ToLower(l.addresses[i])))
				token = hex.EncodeToString(digest[:])
			}
			err := l.service.deliverList(ctx, l.lists[i], l.from, raw, token)
			cancel()
			status.SetStatus(l.addresses[i], lmtpResult(l.service, l.lists[i], err))
			continue
		}
		if refused := sizeRefusal(a.Policy, raw, &largestAttachment); refused != nil {
			status.SetStatus(l.addresses[i], refused)
			continue
		}
		ctx, cancel := context.WithTimeout(l.service.ctx, 45*time.Second)
		token := l.token
		if token != "" {
			digest := sha256.Sum256([]byte(token + "\x00" + strings.ToLower(l.addresses[i])))
			token = hex.EncodeToString(digest[:])
		}
		err := l.service.deliver(ctx, delivery{account: a, from: l.from, rcpt: l.addresses[i], raw: raw, token: token})
		if err == nil {
			l.service.quotaWarning(ctx, a)
		}
		cancel()
		var result error
		var smtpErr *smtp.SMTPError
		if errors.As(err, &smtpErr) {
			result = smtpErr // a Sieve reject, or a deliberate temporary failure
		} else if err != nil {
			result = &smtp.SMTPError{Code: 451, Message: "Delivery temporarily unavailable"}
			if errors.Is(err, ErrQuota) {
				result = &smtp.SMTPError{Code: 452, EnhancedCode: smtp.EnhancedCode{4, 2, 2}, Message: "Mailbox quota exceeded"}
			}
			l.service.log.Warn("mailbox delivery failed", "account", a.ID, "error", err)
		}
		status.SetStatus(l.addresses[i], result)
	}
	return nil
}

func (s *Service) receiveSlot(ctx context.Context) (func(), error) {
	select {
	case s.receiveSlots <- struct{}{}:
		return func() { <-s.receiveSlots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// applyPolicy works out the account's class of service and applies its
// quota, so a quota a class sets reaches EnsureAccount like one the
// directory holds.
func (s *Service) applyPolicy(ctx context.Context, a *Account) error {
	eff, err := s.engine.EffectivePolicy(ctx, a.Address, a.Quota)
	if err != nil {
		return err
	}
	a.Quota = eff.QuotaBytes
	a.Policy = &eff
	return nil
}

// sizeRefusal applies a recipient's class-of-service limits on the size of
// mail received. Each recipient gets their own answer, so one with a small
// limit doesn't bounce the message for the others.
func sizeRefusal(p *mailpolicy.Effective, raw []byte, largest *int64) error {
	if p == nil {
		return nil
	}
	if p.MaxMessageBytes > 0 && int64(len(raw)) > p.MaxMessageBytes {
		return &smtp.SMTPError{Code: 552, EnhancedCode: smtp.EnhancedCode{5, 3, 4}, Message: "Message is larger than this recipient accepts"}
	}
	if p.MaxAttachmentBytes > 0 {
		if *largest < 0 {
			*largest = mailpolicy.LargestAttachment(raw)
		}
		if *largest > p.MaxAttachmentBytes {
			return &smtp.SMTPError{Code: 552, EnhancedCode: smtp.EnhancedCode{5, 3, 4}, Message: "An attachment is larger than this recipient accepts"}
		}
	}
	return nil
}

// lmtpResult turns a delivery error into the recipient's LMTP status: a
// deliberate SMTP answer as is, anything else as a temporary failure.
func lmtpResult(s *Service, what string, err error) error {
	if err == nil {
		return nil
	}
	var smtpErr *smtp.SMTPError
	if errors.As(err, &smtpErr) {
		return smtpErr
	}
	s.log.Warn("mailbox delivery failed", "recipient", what, "error", err)
	return &smtp.SMTPError{Code: 451, Message: "Delivery temporarily unavailable"}
}

// tls12Suites are the TLS 1.2 suites the mail listeners accept: forward
// secret AEAD only. Go's defaults also take the CBC/SHA-1 suites, which
// every client of the last decade can do without and which the MTA and the
// web front already refuse. TLS 1.3 suites aren't configurable and are all
// AEAD.
var tls12Suites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

// publicListen opens a listener for mail apps, which may sit behind a load
// balancer: its PROXY protocol header gives the client's own address, for
// sign-in throttling, logs and the security API's view of the client
// (proxy_protocol_from). The internal listeners (the webmail's IMAP, LMTP,
// HTTP) are reached directly and don't take it.
func (s *Service) publicListen(addr, protocol string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	wrapped, err := proxyproto.Wrap(ln, s.cfg.Server.ProxyProtocolFrom)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	return &abuseListener{Listener: wrapped, abuse: s.abuse, protocol: protocol}, nil
}

// abuseListener turns away clients over their limit before they cost a TLS
// handshake. It takes the client's own address, so it sits inside the PROXY
// protocol listener, which has already read the header by the time it delivers
// a connection. The shared connection pool has no per-client limit, so without
// this one address could hold every slot and lock out everyone.
type abuseListener struct {
	net.Listener
	abuse *abuse.Engine
	// protocol is what allow and deny rules know this listener as.
	protocol string
}

func (l *abuseListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if _, denied := l.abuse.DenyPeer(c.RemoteAddr().String(), l.protocol); denied || l.abuse.Refuse(c.RemoteAddr().String()) {
			_ = c.Close()
			continue
		}
		release, ok := l.abuse.Acquire(c.RemoteAddr().String(), l.protocol)
		if !ok {
			_ = c.Close()
			continue
		}
		return &limitedConn{Conn: c, release: release}, nil
	}
}
