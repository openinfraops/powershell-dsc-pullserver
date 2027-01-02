package logs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

const (
	// syslogQueueSize is the maximum size of the non-blocking queue.
	syslogQueueSize = 10000
	// syslogDialTimeout bounds the connection to a syslog server.
	syslogDialTimeout = 3 * time.Second
	// syslogWriteTimeout bounds each network write.
	syslogWriteTimeout = 3 * time.Second
	// syslogShutdownFlushTime is the queue flush window at shutdown.
	syslogShutdownFlushTime = 1 * time.Second
	// syslogShutdownTimeout bounds the wait for the syslog goroutine to stop.
	syslogShutdownTimeout = 5 * time.Second
	// syslogInitialBackoff / syslogMaxBackoff : reconnection with backoff.
	syslogInitialBackoff = 500 * time.Millisecond
	syslogMaxBackoff     = 30 * time.Second
	// syslogDropWarnInterval limits the frequency of the full-queue WARN.
	syslogDropWarnInterval = 30 * time.Second
	// syslogMaxMsgLen bounds the length of an emitted RFC 5424 message.
	syslogMaxMsgLen = 48 * 1024
	// syslogAuditSDID is the structured-data ID carrying audit events, so they
	// form a distinct and filterable stream.
	syslogAuditSDID = "audit@48577"
	// syslogAuditSeverity is the severity (notice) of audit events.
	syslogAuditSeverity = 5
)

// syslogMessage is a record ready to be formatted as RFC 5424.
type syslogMessage struct {
	severity int
	msgID    string
	sd       string
	msg      string
}

// syslogSink is the syslog output (singleton). Emission is non-blocking: the
// caller drops a message into a bounded queue; a background goroutine uses it to
// open the connection, format and send the messages, with automatic reconnection
// and backoff.
type syslogSink struct {
	cfg         config.SyslogConfig
	network     string
	address     string
	facility    int
	appName     string
	minSeverity int
	tlsConfig   *tls.Config
	queue       chan syslogMessage
	ctx         context.Context
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	dropped     atomic.Int64
	lastWarn    atomic.Int64
}

var (
	syslogMu  sync.RWMutex
	syslogPtr *syslogSink
)

// getSink returns the current syslog output, or nil if disabled.
func getSink() *syslogSink {
	syslogMu.RLock()
	defer syslogMu.RUnlock()
	return syslogPtr
}

// InitSyslog initializes (or re-initializes) the syslog output from the
// configuration. Returns an error for an invalid configuration (startup must
// then fail). If enabled is false, the syslog output is disabled and the
// function is a no-op.
func InitSyslog(cfg config.SyslogConfig) error {
	syslogMu.Lock()
	defer syslogMu.Unlock()

	// Stop any previous output (useful on re-initialization).
	if syslogPtr != nil {
		syslogPtr.stop()
		syslogPtr = nil
	}
	if !cfg.Enabled {
		return nil
	}

	network := strings.ToLower(strings.TrimSpace(cfg.Network))
	if network == "" {
		network = "tcp+tls"
	}
	if network != "udp" && network != "tcp" && network != "tcp+tls" {
		return fmt.Errorf("syslog.network %q invalid: must be udp, tcp or tcp+tls", cfg.Network)
	}
	if strings.TrimSpace(cfg.Address) == "" {
		return fmt.Errorf("syslog.address is required when syslog is enabled")
	}
	facility, err := facilityNumber(cfg.Facility)
	if err != nil {
		return err
	}
	appName := sanitizeAppName(cfg.AppName)
	minSev, err := severityFromLevelString(cfg.MinLevel)
	if err != nil {
		return err
	}

	var tlsCfg *tls.Config
	if network == "tcp+tls" {
		tlsCfg, err = buildSyslogTLSConfig(cfg)
		if err != nil {
			return err
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &syslogSink{
		cfg:         cfg,
		network:     network,
		address:     cfg.Address,
		facility:    facility,
		appName:     appName,
		minSeverity: minSev,
		tlsConfig:   tlsCfg,
		queue:       make(chan syslogMessage, syslogQueueSize),
		ctx:         ctx,
		cancel:      cancel,
	}

	// Security: startup warnings for unsafe transports.
	if network == "udp" {
		_ = writeFileLineClassified("WARN [SYSLOG] UDP transport (unencrypted, unreliable). Prefer tcp+tls (RFC 5425) in production.")
	}
	if network == "tcp+tls" && cfg.InsecureSkipVerify {
		_ = writeFileLineClassified("WARN [SYSLOG] Verification of the syslog server certificate is disabled (insecure_skip_verify: true).")
	}

	syslogPtr = s
	s.wg.Add(1)
	go s.run()
	return nil
}

// CloseSyslog stops the syslog output and tries to flush the remaining queue.
// Idempotent; to be called at shutdown.
func CloseSyslog() {
	syslogMu.Lock()
	defer syslogMu.Unlock()
	if syslogPtr == nil {
		return
	}
	syslogPtr.stop()
	syslogPtr = nil
}

// buildSyslogTLSConfig builds the TLS configuration for the tcp+tls transport
// (RFC 5425), validating the authority files and the optional client certificate
// pair.
func buildSyslogTLSConfig(cfg config.SyslogConfig) (*tls.Config, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.InsecureSkipVerify {
		// #nosec G402 -- InsecureSkipVerify is an explicit, operator-controlled
		// setting (insecure_skip_verify) that is only honoured when the operator
		// opts in; it triggers a startup WARN and is refused by default. It is
		// never enabled implicitly.
		tlsCfg.InsecureSkipVerify = true
		return tlsCfg, nil
	}
	if cfg.CAFile != "" {
		pemData, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("syslog.ca_file: %v", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("syslog.ca_file: no valid certificate in %s", cfg.CAFile)
		}
		tlsCfg.RootCAs = pool
	}
	if (cfg.ClientCertFile == "") != (cfg.ClientKeyFile == "") {
		return nil, fmt.Errorf("syslog.client_cert_file and syslog.client_key_file must both be set")
	}
	if cfg.ClientCertFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.ClientCertFile, cfg.ClientKeyFile)
		if err != nil {
			return nil, fmt.Errorf("syslog client certificate: %v", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	return tlsCfg, nil
}

// enqueueSyslogFromMessage analyses the level of an application message and
// forwards it to syslog (if enabled), honoring min_level. Non-blocking.
func enqueueSyslogFromMessage(message string) {
	s := getSink()
	if s == nil {
		return
	}
	sev := severityFromLevel(parseLevel(message))
	if sev > s.minSeverity {
		return
	}
	s.enqueue(syslogMessage{severity: sev, msgID: "-", sd: "-", msg: SanitizeLogMessage(message)})
}

// enqueueSyslogLevel analyses the level of a log/slog record and forwards it to
// syslog (if enabled), honoring min_level. It uses the explicit slog level rather
// than scanning the message prefix, so a JSON-encoded record is still classified
// correctly (OPT4/F25). Non-blocking.
func enqueueSyslogLevel(msg string, level slog.Level) {
	s := getSink()
	if s == nil {
		return
	}
	sev := severityForSlogLevel(level)
	if sev > s.minSeverity {
		return
	}
	s.enqueue(syslogMessage{severity: sev, msgID: "-", sd: "-", msg: SanitizeLogMessage(msg)})
}

// severityForSlogLevel maps a slog.Level to the RFC 5424 severity (the lower the
// value, the more urgent).
func severityForSlogLevel(level slog.Level) int {
	switch {
	case level >= slog.LevelError:
		return 3
	case level >= slog.LevelWarn:
		return 4
	case level >= slog.LevelInfo:
		return 6
	default:
		return 7
	}
}

// WriteAudit forwards an audit event to syslog (if enabled) as a distinct
// stream via RFC 5424 structured data (SD-ID audit@48577). Audit ignores the
// min_level filter: it is always emitted. Non-blocking.
func WriteAudit(userEmail, action, target, details, ip string) {
	s := getSink()
	if s == nil {
		return
	}
	sd := fmt.Sprintf("[%s user=%q action=%q target=%q ip=%q]",
		syslogAuditSDID,
		sanitizeSDParam(userEmail),
		sanitizeSDParam(action),
		sanitizeSDParam(target),
		sanitizeSDParam(ip))
	s.enqueue(syslogMessage{severity: syslogAuditSeverity, msgID: "AUDIT", sd: sd, msg: SanitizeLogMessage(details)})
}

// enqueue drops a message into the bounded queue. If the queue is full, it
// applies a drop-oldest policy (removes the oldest message) and increments a
// loss counter, with a local WARN limited in frequency.
func (s *syslogSink) enqueue(m syslogMessage) {
	if m.msg == "" {
		m.msg = "-"
	}
	select {
	case s.queue <- m:
		return
	default:
	}
	// Full queue: remove the oldest message then retry (drop-oldest).
	select {
	case <-s.queue:
		s.dropped.Add(1)
		s.warnDropped()
	default:
	}
	select {
	case s.queue <- m:
	default:
		s.dropped.Add(1)
		s.warnDropped()
	}
}

func (s *syslogSink) warnDropped() {
	now := time.Now().UnixNano()
	last := s.lastWarn.Load()
	if now-last < int64(syslogDropWarnInterval) {
		return
	}
	if s.lastWarn.CompareAndSwap(last, now) {
		_ = writeFileLineClassified(fmt.Sprintf("WARN [SYSLOG] Syslog queue full, %d message(s) dropped (drop-oldest).", s.dropped.Load()))
	}
}

// run is the background goroutine: opens the connection, sends the messages and
// reconnects with backoff on failure. At the end of the context (shutdown), it
// tries to flush the remaining queue then stops.
func (s *syslogSink) run() {
	defer s.wg.Done()
	backoff := syslogInitialBackoff
	for {
		conn, err := s.connect()
		if err != nil {
			_ = writeFileLineClassified(fmt.Sprintf("WARN [SYSLOG] Unable to connect to %s/%s: %v", s.address, s.network, err))
			if !s.sleepCtx(backoff) {
				s.dropRemaining()
				return
			}
			backoff = nextBackoff(backoff)
			continue
		}
		backoff = syslogInitialBackoff

		reconnect := false
		for !reconnect {
			select {
			case <-s.ctx.Done():
				_ = conn.Close()
				s.flushRemaining(conn)
				return
			case m := <-s.queue:
				if err := s.write(conn, m); err != nil {
					_ = writeFileLineClassified(fmt.Sprintf("WARN [SYSLOG] Sending to %s failed: %v", s.address, err))
					_ = conn.Close()
					reconnect = true
				}
			}
		}
	}
}

// connect opens a connection to the syslog server according to the transport.
func (s *syslogSink) connect() (net.Conn, error) {
	dialer := &net.Dialer{Timeout: syslogDialTimeout}
	switch s.network {
	case "udp":
		return dialer.Dial("udp", s.address)
	case "tcp":
		return dialer.Dial("tcp", s.address)
	case "tcp+tls":
		return tls.DialWithDialer(dialer, "tcp", s.address, s.tlsConfig)
	}
	return nil, fmt.Errorf("unknown network %q", s.network)
}

// write formats and sends an RFC 5424 message on the connection. For stream
// transports (tcp, tcp+tls), a line break is added as a delimiter
// (non-transparent framing, accepted by rsyslog/syslog-ng).
func (s *syslogSink) write(conn net.Conn, m syslogMessage) error {
	frame := formatRFC5424(s.facility, m.severity, s.appName, m.msgID, m.sd, m.msg)
	frame = truncateString(frame, syslogMaxMsgLen)
	if s.network != "udp" {
		frame += "\n"
	}
	_ = conn.SetWriteDeadline(time.Now().Add(syslogWriteTimeout))
	_, err := conn.Write([]byte(frame))
	return err
}

// flushRemaining tries to send the remaining queue messages on an open
// connection, within the syslogShutdownFlushTime limit.
func (s *syslogSink) flushRemaining(conn net.Conn) {
	deadline := time.Now().Add(syslogShutdownFlushTime)
	for {
		select {
		case m := <-s.queue:
			if err := s.write(conn, m); err != nil {
				s.dropRemaining()
				return
			}
		default:
			return
		}
		if time.Now().After(deadline) {
			s.dropRemaining()
			return
		}
	}
}

// dropRemaining empties the queue without sending (used at shutdown or on flush
// failure), counting the lost messages.
func (s *syslogSink) dropRemaining() {
	for {
		select {
		case <-s.queue:
			s.dropped.Add(1)
		default:
			return
		}
	}
}

func (s *syslogSink) sleepCtx(d time.Duration) bool {
	select {
	case <-s.ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// stop cancels the context and waits for the goroutine to finish, within a
// bounded window, without ever blocking indefinitely.
func (s *syslogSink) stop() {
	s.cancel()
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(syslogShutdownTimeout):
	}
}

func nextBackoff(cur time.Duration) time.Duration {
	next := cur * 2
	if next > syslogMaxBackoff {
		return syslogMaxBackoff
	}
	return next
}

// parseLevel extracts the level of a log message from its prefix (e.g.
// "INFO [...]", "ERROR [...]", "WARN [...]", "ALERT [...]", "[ERROR] ...").
// Returns "info" by default if the prefix is not recognized.
func parseLevel(msg string) string {
	fields := strings.Fields(msg)
	if len(fields) == 0 {
		return "info"
	}
	tok := strings.Trim(fields[0], "[]")
	switch strings.ToUpper(tok) {
	case "DEBUG":
		return "debug"
	case "INFO", "NOTICE":
		return "info"
	case "WARN", "WARNING":
		return "warning"
	case "ERROR", "ERR":
		return "error"
	case "ALERT", "CRITICAL", "CRIT", "FATAL", "EMERG":
		return "critical"
	}
	return "info"
}

// severityFromLevel maps the level of an application message to the RFC 5424
// severity (the lower the value, the more urgent).
func severityFromLevel(level string) int {
	switch level {
	case "debug":
		return 7
	case "warning", "warn", "notice":
		return 4
	case "error", "err":
		return 3
	case "critical", "crit", "fatal", "alert", "emerg":
		return 2
	default:
		return 6
	}
}

// severityFromLevelString maps a configured min_level to the severity.
func severityFromLevelString(level string) (int, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return 7, nil
	case "info", "notice", "":
		return 6, nil
	case "warning", "warn":
		return 4, nil
	case "error", "err":
		return 3, nil
	case "critical", "crit", "alert":
		return 2, nil
	}
	return 0, fmt.Errorf("syslog.min_level %q invalid (debug|info|warning|error|critical)", level)
}

// facilityNumber maps a named facility to its RFC 5424 code.
func facilityNumber(name string) (int, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "kern":
		return 0, nil
	case "user":
		return 1, nil
	case "mail":
		return 2, nil
	case "daemon":
		return 3, nil
	case "auth", "security":
		return 4, nil
	case "syslog":
		return 5, nil
	case "lpr":
		return 6, nil
	case "news":
		return 7, nil
	case "uucp":
		return 8, nil
	case "cron":
		return 9, nil
	case "authpriv":
		return 10, nil
	case "ftp":
		return 11, nil
	case "local0":
		return 16, nil
	case "local1":
		return 17, nil
	case "local2":
		return 18, nil
	case "local3":
		return 19, nil
	case "local4":
		return 20, nil
	case "local5":
		return 21, nil
	case "local6":
		return 22, nil
	case "local7":
		return 23, nil
	case "":
		return 16, nil
	}
	return 0, fmt.Errorf("syslog.facility %q unknown", name)
}

// formatRFC5424 builds an RFC 5424 message.
//
//	<PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
func formatRFC5424(facility, severity int, appName, msgID, sd, msg string) string {
	pri := facility*8 + severity
	ts := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	host := "-"
	if h, err := os.Hostname(); err == nil && h != "" {
		host = sanitizeHostname(h)
	}
	pid := strconv.Itoa(os.Getpid())
	if msgID == "" {
		msgID = "-"
	}
	if sd == "" {
		sd = "-"
	}
	if msg == "" {
		msg = "-"
	}
	return fmt.Sprintf("<%d>1 %s %s %s %s %s %s %s", pri, ts, host, appName, pid, msgID, sd, msg)
}

// sanitizeAppName cleans the RFC 5424 APP-NAME (max 48 chars, no spaces or
// control characters). Empty / unreadable -> "dsc-pull-server".
func sanitizeAppName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "dsc-pull-server"
	}
	var b strings.Builder
	for _, r := range name {
		if r <= 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= 48 {
			break
		}
	}
	if b.Len() == 0 {
		return "dsc-pull-server"
	}
	return b.String()
}

// sanitizeHostname cleans the RFC 5424 HOSTNAME (max 255 chars, no spaces or
// control characters).
func sanitizeHostname(h string) string {
	h = strings.TrimSpace(h)
	var b strings.Builder
	for _, r := range h {
		if r <= 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= 255 {
			break
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

// sanitizeSDParam cleans the value of an RFC 5424 structured-data parameter
// (forbidden: `"`, `\`, `]` and control characters).
func sanitizeSDParam(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '"' || r == '\\' || r == ']' || r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// truncateString truncates a string to max bytes without breaking a UTF-8 rune.
func truncateString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	s = s[:max]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
