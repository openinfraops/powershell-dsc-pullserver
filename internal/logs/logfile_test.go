package logs

import (
	"os"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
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
	for _, cat := range []Category{CategoryUI, CategoryDSC, CategoryScheduler, CategoryCore} {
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
	for _, cat := range []Category{CategoryUI, CategoryDSC, CategoryScheduler, CategoryCore} {
		p, _ := categoryLogPath(cat)
		if p == combined {
			t.Fatalf("category %q shares the combined log path", cat)
		}
	}
}

func TestWriteLogFileWritesCategoryFile(t *testing.T) {
	prev := global.AppConfig
	global.AppConfig = &schema.AppConfig{}
	t.Cleanup(func() { global.AppConfig = prev })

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
	prev := global.AppConfig
	global.AppConfig = &schema.AppConfig{}
	t.Cleanup(func() { global.AppConfig = prev })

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
