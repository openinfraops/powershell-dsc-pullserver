package logs

import (
	"log"
	"os"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

func TestClassifyMessage(t *testing.T) {
	cases := []struct {
		msg  string
		want Category
	}{
		// UI / API / web.
		{"INFO [HTTP] GET /api/v1/agents 200", CategoryUI},
		{"INFO [DSC WebUI] UI/API (HTTPS) on :8443", CategoryUI},
		{"INFO [API][PRE-ENROLL] Agent pre-enrolled: NodeName=x", CategoryUI},
		{"WARN [SEARCH] agents query: boom", CategoryUI},
		{"INFO [ABOUT] GitHub latest release check OK", CategoryUI},
		{"INFO [SAML] SAML Authentication activated", CategoryUI},

		// Scheduler & scheduled tasks.
		{"WARN [SCHEDULER] Failed to register scheduler task", CategoryScheduler},
		{"INFO [REPORT CLEANUP] Enabled: retention=30", CategoryScheduler},
		{"INFO [AGENT PURGE] Enabled", CategoryScheduler},
		{"INFO [CONFIG VERSION CLEANUP] Enabled", CategoryScheduler},
		{"ALERT [ERROR DETECTION] spike", CategoryScheduler},
		{"INFO [RELEASE CHECK] Up to date", CategoryScheduler},
		{"INFO [INDEX MAINTENANCE] Enabled", CategoryScheduler},
		{"INFO [LOG ROTATION] Enabled", CategoryScheduler},
		{"INFO [CONFIGURATION REPO] Sync started", CategoryScheduler},

		// DSC / node-side protocol.
		{"[DSC][TLS] Client certificate received", CategoryDSC},
		{"INFO [DSC Core Server] DSC Server (HTTPS)", CategoryDSC},
		{"[REGISTER][CONFIG] registrationKey missing", CategoryDSC},
		{"[RECOMPILE] Compilation completed for n", CategoryDSC},
		{"[CERTROTATION] Rotated certificate", CategoryDSC},
		{"[REREGISTRATION] Rejected re-registration", CategoryDSC},
		{"[IDENTITY] details", CategoryDSC},
		{"[GETDSCACTION-NODE] Start", CategoryDSC},
		{"[CONFIGURATIONCONTENT] AgentId=x", CategoryDSC},

		// Not prefixed or foundation => core.
		{"AgentTagsSetHandler: DB query error", CategoryCore},
		{"WARN [SECURITY] shared_secret is not set", CategoryCore},
		{"INFO [INITDB] DB schema checked", CategoryCore},
		{"INFO [SHUTDOWN] Shutdown requested", CategoryCore},
		{"INFO [BUILD] v1.9.4", CategoryCore},
	}
	for _, tc := range cases {
		if got := classifyMessage(tc.msg); got != tc.want {
			t.Fatalf("classifyMessage(%q) = %q, want %q", tc.msg, got, tc.want)
		}
	}
}

func TestCategoryLogPathDistinct(t *testing.T) {
	seen := map[string]bool{}
	for _, cat := range []Category{CategoryUI, CategoryDSC, CategoryScheduler, CategoryCore, CategoryError} {
		p, err := categoryLogPath(cat)
		if err != nil {
			t.Fatalf("categoryLogPath(%q): %v", cat, err)
		}
		if p == "" {
			t.Fatalf("categoryLogPath(%q) is empty", cat)
		}
		if seen[p] {
			t.Fatalf("duplicate log path %q", p)
		}
		seen[p] = true
	}

	combined, err := currentLogPath()
	if err != nil {
		t.Fatalf("currentLogPath: %v", err)
	}
	for _, cat := range []Category{CategoryUI, CategoryDSC, CategoryScheduler, CategoryCore, CategoryError} {
		p, _ := categoryLogPath(cat)
		if p == combined {
			t.Fatalf("category %q shares the combined log path", cat)
		}
	}
}

func TestWriteLogFileWritesCategoryFile(t *testing.T) {
	prev := config.Current
	config.Current = &config.AppConfig{}
	t.Cleanup(func() { config.Current = prev })

	const msg = "INFO [HTTP] GET /web/ 200"
	if err := WriteLogFile(msg); err != nil {
		t.Fatalf("WriteLogFile: %v", err)
	}

	uiPath, err := categoryLogPath(CategoryUI)
	if err != nil {
		t.Fatalf("categoryLogPath: %v", err)
	}
	data, err := os.ReadFile(uiPath)
	if err != nil {
		t.Fatalf("read UI log: %v", err)
	}
	if !strings.Contains(string(data), msg) {
		t.Fatalf("UI log does not contain the message. got:\n%s", string(data))
	}

	// The message must also remain in the combined log.
	combined, err := currentLogPath()
	if err != nil {
		t.Fatalf("currentLogPath: %v", err)
	}
	combinedData, err := os.ReadFile(combined)
	if err != nil {
		t.Fatalf("read combined log: %v", err)
	}
	if !strings.Contains(string(combinedData), msg) {
		t.Fatalf("combined log does not contain the message. got:\n%s", string(combinedData))
	}
}

// TestWriteLogFileCategoryRoutesDSC checks that an HTTP access line of the DSC
// core server (agent request -> DSC) is routed explicitly to the file dedicated
// to the dsc category, and not to the UI one (regression: the generic "[HTTP]"
// marker misclassified it as UI).
func TestWriteLogFileCategoryRoutesDSC(t *testing.T) {
	prev := config.Current
	config.Current = &config.AppConfig{}
	t.Cleanup(func() { config.Current = prev })

	const msg = "INFO [HTTP] POST /PSDSCPullServer.svc/Nodes(AgentId='946D6360-05A4-11F1-872F-005056B8707A')/SendReport 10.2.36.168:58687 200"
	if err := WriteLogFileCategory(msg, CategoryDSC); err != nil {
		t.Fatalf("WriteLogFileCategory: %v", err)
	}

	dscPath, err := categoryLogPath(CategoryDSC)
	if err != nil {
		t.Fatalf("categoryLogPath(DSC): %v", err)
	}
	data, err := os.ReadFile(dscPath)
	if err != nil {
		t.Fatalf("read DSC log: %v", err)
	}
	if !strings.Contains(string(data), msg) {
		t.Fatalf("DSC log does not contain the message. got:\n%s", string(data))
	}

	// The line must NOT land in the UI file.
	uiPath, err := categoryLogPath(CategoryUI)
	if err != nil {
		t.Fatalf("categoryLogPath(UI): %v", err)
	}
	uiData, err := os.ReadFile(uiPath)
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("read UI log: %v", err)
	}
	if strings.Contains(string(uiData), msg) {
		t.Fatalf("DSC access log leaked into the UI log file")
	}
}

func TestIsErrorLevelMessage(t *testing.T) {
	cases := []struct {
		msg  string
		want bool
	}{
		// Real errors -> captured.
		{"[API][DB] Agent skipped, scan error: boom", true},
		{"[API][DB] Failed to trash agent: boom", true},
		{"ERROR [INITDB] Failed to execute SQL schema: boom", true},
		{"[SENDREPORT] Error parsing report JSON: boom", true},
		{"[GETDSCACTION-NODE] Error opening database: boom", true},
		{"[SAML] Denied: e-mail already belongs to another account", true},
		{"[SCHEDULER] Failed to register scheduler task", true},
		{"[NOTIFICATION] Failed to create security notification", true},
		{"AgentTagsSetHandler: DB query error", true},
		// Informational / non-errors -> NOT captured.
		{"INFO [HTTP] GET /api/v1/agents 200", false},
		{"INFO [DSC WebUI] UI/API (HTTPS) on :8443", false},
		{"INFO [BUILD] v1.9.4", false},
		{"INFO [INITDB] DB schema checked", false},
		{"WARN [SECURITY] shared_secret is not set", false},
		{"INFO [RECOMPILE] Compilation completed for n", false},
		{"[DSC][TLS] Client certificate received", false},
	}
	for _, tc := range cases {
		if got := isErrorLevelMessage(tc.msg); got != tc.want {
			t.Fatalf("isErrorLevelMessage(%q) = %v, want %v", tc.msg, got, tc.want)
		}
	}
}

// TestWriteLogFileWritesErrorFile checks that an error-level message is mirrored
// to dsc-pull-server-error.log.
// TestSanitizeLogMessageStripsCRLF is the F25 regression guard for log-line
// injection: user-controlled fields (URL, RemoteAddr, DSC client-certificate
// Subject, request body excerpts...) are rendered into log lines, and a value
// carrying a CR/LF would otherwise forge a second log line. SanitizeLogMessage
// must neutralize every control character so a single log entry can never be
// split into multiple lines or smuggled injection content.
func TestSanitizeLogMessageStripsCRLF(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{name: "plain text unchanged", in: "INFO [HTTP] GET /api/v1/agents 200", want: "INFO [HTTP] GET /api/v1/agents 200"},
		{name: "CRLF becomes spaces", in: "legit\r\n[FAKE] injected", want: "legit  [FAKE] injected"},
		{name: "CR only becomes space", in: "a\rb", want: "a b"},
		{name: "LF only becomes space", in: "a\nb", want: "a b"},
		{name: "tab becomes space", in: "a\tb", want: "a b"},
		{name: "no trailing newline remains", in: "line\n", want: "line "},
		{name: "double newline becomes two spaces", in: "a\n\nb", want: "a  b"},
		{name: "other control chars become question mark", in: "a\x01b\x02c", want: "a?b?c"},
		{name: "DEL becomes question mark", in: "ok\x7f", want: "ok?"},
		{name: "utf-8 preserved", in: "caf\xc3\xa9", want: "caf\xc3\xa9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SanitizeLogMessage(tc.in); got != tc.want {
				t.Fatalf("SanitizeLogMessage(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestSanitizeLogMessageNeverLeavesALineBreak is the invariant form of the
// previous test: whatever the input, the sanitized output must never contain a
// raw CR or LF, so a single log write can never forge an additional line.
func TestSanitizeLogMessageNeverLeavesALineBreak(t *testing.T) {
	hostile := []string{
		"\r\n\r\n[FAKE] ERROR attacker-controlled\r\n",
		"Subject=CN=evil\r\nO=Injected\r\n",
		"body=\x00\x01\x02",
		"multi\r\nline\r\ninjection",
	}
	for _, in := range hostile {
		got := SanitizeLogMessage(in)
		if strings.ContainsAny(got, "\r\n") {
			t.Fatalf("SanitizeLogMessage(%q) left a line break: %q", in, got)
		}
		if strings.Contains(got, "attacker-controlled") && strings.Contains(got, "[FAKE]") {
			// The injected marker must be on the same line (space-separated), never
			// a fresh line.
			if strings.Contains(got, "\n[FAKE]") || strings.Contains(got, "\r[FAKE]") {
				t.Fatalf("injection forged a new line: %q", got)
			}
		}
	}
}

func TestWriteLogFileWritesErrorFile(t *testing.T) {
	prev := config.Current
	config.Current = &config.AppConfig{}
	t.Cleanup(func() { config.Current = prev })

	const msg = "[API][DB] Failed to trash agent 09B8DF8D: scan error"
	if err := WriteLogFile(msg); err != nil {
		t.Fatalf("WriteLogFile: %v", err)
	}

	errPath, err := errorLogPath()
	if err != nil {
		t.Fatalf("errorLogPath: %v", err)
	}
	data, err := os.ReadFile(errPath)
	if err != nil {
		t.Fatalf("read error log: %v", err)
	}
	if !strings.Contains(string(data), msg) {
		t.Fatalf("error log does not contain the message. got:\n%s", string(data))
	}
}

// TestStdLogRedirectRoutesErrors checks that the standard "log" package (used by
// handlers for console-only messages) is routed into the error log via
// RedirectStdLog.
func TestStdLogRedirectRoutesErrors(t *testing.T) {
	prev := config.Current
	config.Current = &config.AppConfig{}
	t.Cleanup(func() { config.Current = prev })

	// Save the original output/flags so other tests are unaffected.
	origOut := log.Writer()
	origFlags := log.Flags()
	t.Cleanup(func() { log.SetOutput(origOut); log.SetFlags(origFlags) })

	RedirectStdLog()

	const msg = "[DB] query error: boom"
	log.Printf("%s", msg)

	errPath, err := errorLogPath()
	if err != nil {
		t.Fatalf("errorLogPath: %v", err)
	}
	data, err := os.ReadFile(errPath)
	if err != nil {
		t.Fatalf("read error log: %v", err)
	}
	if !strings.Contains(string(data), msg) {
		t.Fatalf("error log does not contain the std-log message. got:\n%s", string(data))
	}
}
