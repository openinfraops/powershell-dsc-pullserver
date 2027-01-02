package logs

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/utils"
)

const (
	defaultMaxLogSizeMB  = 10
	defaultMaxLogBackups = 5
	defaultMaxLogAgeDays = 30
)

var logMu sync.Mutex

// testWriter, when set, captures every line that writeFileLineWithError would
// otherwise write to the log files. It is a test seam (OPT4/F25 secret-leak
// test): when non-nil the line is written to testWriter and the filesystem
// writes are skipped, so a test can capture the exact rendered output without
// touching the binary's directory. It is never set in production.
var testWriter io.Writer

// SetTestWriter installs (or clears, with nil) the test capture writer.
func SetTestWriter(w io.Writer) { testWriter = w }

// Category identifies a logical log stream, used to route each message to a
// dedicated file while keeping the combined log.
type Category string

const (
	CategoryUI        Category = "ui"
	CategoryDSC       Category = "dsc"
	CategoryScheduler Category = "scheduler"
	CategoryCore      Category = "core"
	CategoryError     Category = "error"
)

// categoryMarkers associates a prefix marker (compared case-insensitively,
// anywhere in the message) with its category. The most specific markers come
// before the more generic ones (e.g. "[DSC CORE SERVER]" before "[DSC]") to
// avoid false positives.
var categoryMarkers = []struct {
	marker   string
	category Category
}{
	// Scheduled tasks (scheduler).
	{marker: "[SCHEDULER]", category: CategoryScheduler},
	{marker: "[REPORT CLEANUP]", category: CategoryScheduler},
	{marker: "[AGENT PURGE]", category: CategoryScheduler},
	{marker: "[EPHEMERAL NODE CLEANUP]", category: CategoryScheduler},
	{marker: "[CONFIG VERSION CLEANUP]", category: CategoryScheduler},
	{marker: "[ERROR DETECTION]", category: CategoryScheduler},
	{marker: "[RELEASE CHECK]", category: CategoryScheduler},
	{marker: "[INDEX MAINTENANCE]", category: CategoryScheduler},
	{marker: "[LOG ROTATION]", category: CategoryScheduler},
	{marker: "[CONFIGURATION REPO]", category: CategoryScheduler},

	// Web / API interface.
	{marker: "[HTTP]", category: CategoryUI},
	{marker: "[DSC WEBUI]", category: CategoryUI},
	{marker: "[API]", category: CategoryUI},
	{marker: "[SEARCH]", category: CategoryUI},
	{marker: "[ABOUT]", category: CategoryUI},
	{marker: "[SAML]", category: CategoryUI},

	// DSC protocol on the node side.
	{marker: "[DSC CORE SERVER]", category: CategoryDSC},
	{marker: "[REGISTER]", category: CategoryDSC},
	{marker: "[RECOMPILE]", category: CategoryDSC},
	{marker: "[GETDSCACTION-NODE]", category: CategoryDSC},
	{marker: "[CERTROTATION]", category: CategoryDSC},
	{marker: "[REREGISTRATION]", category: CategoryDSC},
	{marker: "[IDENTITY]", category: CategoryDSC},
	{marker: "[CONFIGURATIONCONTENT]", category: CategoryDSC},
	{marker: "[DSC]", category: CategoryDSC},
}

// classifyMessage determines the category of a message from its prefix.
// Messages without a recognized marker go into the "core" bucket.
func classifyMessage(msg string) Category {
	upper := strings.ToUpper(msg)
	for _, m := range categoryMarkers {
		if strings.Contains(upper, m.marker) {
			return m.category
		}
	}
	return CategoryCore
}

// categoryLogPath returns the path of the log file dedicated to a category.
func categoryLogPath(cat Category) (string, error) {
	exePath, err := utils.ExePath()
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(exePath)
	switch cat {
	case CategoryUI:
		return filepath.Join(dir, "dsc-pull-server-ui.log"), nil
	case CategoryDSC:
		return filepath.Join(dir, "dsc-pull-server-dsc.log"), nil
	case CategoryScheduler:
		return filepath.Join(dir, "dsc-pull-server-scheduler.log"), nil
	case CategoryCore:
		return filepath.Join(dir, "dsc-pull-server-core.log"), nil
	case CategoryError:
		return filepath.Join(dir, "dsc-pull-server-error.log"), nil
	default:
		return filepath.Join(dir, "dsc-pull-server.log"), nil
	}
}

// errorLogPath returns the path of the dedicated error log file, which mirrors
// every error-level message (SQL / DB errors and the like). Unlike the
// per-category files, it is written unconditionally (not gated by
// disable_category_logs) so operators always have a place to look.
func errorLogPath() (string, error) {
	exePath, err := utils.ExePath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(exePath), "dsc-pull-server-error.log"), nil
}

// categoryLogsEnabled reports whether the per-category log files are written in
// addition to the combined log. Enabled by default; can be disabled via
// dsc_pull_server.disable_category_logs=true.
func categoryLogsEnabled() bool {
	cfg := config.Current
	if cfg == nil {
		return true
	}
	return !cfg.DSCPullServer.DisableCategoryLogs
}

func currentLogPath() (string, error) {
	exePath, err := utils.ExePath()
	if err != nil {
		return "", fmt.Errorf("[LOG] Unable to locate the executable: %v", err)
	}
	return filepath.Join(filepath.Dir(exePath), "dsc-pull-server.log"), nil
}

// WriteLogFile writes a message to the local log file (next to the binary) then
// forwards it to syslog (if enabled). The message category is inferred from its
// prefix (classifyMessage). The syslog send is non-blocking: a slow or
// unreachable syslog server never affects local writes or requests.
func WriteLogFile(message string) error {
	err := writeFileLine(message, classifyMessage(message))
	enqueueSyslogFromMessage(message)
	return err
}

// WriteLogFileCategory writes a message to the combined log file and to the
// file dedicated to the given category, without going through marker-based
// classification. Allows routing a line explicitly (e.g. the DSC core server
// HTTP accesses to dsc-pull-server-dsc.log) regardless of its prefix.
func WriteLogFileCategory(message string, category Category) error {
	err := writeFileLine(message, category)
	enqueueSyslogFromMessage(message)
	return err
}

// writeFileLineClassified writes a line whose category is inferred from its
// prefix (classifyMessage), without forwarding to syslog. Equivalent to
// WriteLogFile without the syslog emission.
func writeFileLineClassified(message string) error {
	return writeFileLine(message, classifyMessage(message))
}

// writeFileLine writes a line (formatted and sanitized) to the combined log and
// to the file dedicated to the given category, without forwarding to syslog.
// Used by WriteLogFile, WriteLogFileCategory and by the internal syslog warnings
// (to avoid any re-injection loop). Error-level lines are additionally mirrored
// to the dedicated error log (dsc-pull-server-error.log).
func writeFileLine(message string, category Category) error {
	return writeFileLineWithError(message, category, isErrorLevelMessage(message))
}

// writeFileLineWithError writes a line like writeFileLine, but the decision to
// mirror an error-level line to the dedicated error log is taken explicitly
// (isErr) rather than by scanning the message for error keywords. The slog
// handler (OPT4/F25) uses it so a leveled slog.Error is always mirrored even
// when its message text carries no error keyword (e.g. a JSON-encoded record).
func writeFileLineWithError(message string, category Category, isErr bool) error {
	logMu.Lock()
	defer logMu.Unlock()

	now := time.Now().Format("2006-01-02 15:04:05")
	logLine := fmt.Sprintf("[%s] %s\n", now, SanitizeLogMessage(message))

	// Test seam (OPT4/F25): when capturing, write the line to testWriter and
	// skip the filesystem writes entirely.
	if testWriter != nil {
		_, _ = testWriter.Write([]byte(logLine))
		return nil
	}

	// The combined log is always written (backward compatibility, existing tooling).
	combinedPath, err := currentLogPath()
	if err != nil {
		return err
	}
	if err := appendLogLine(combinedPath, logLine); err != nil {
		return err
	}

	// According to the given category, also write the dedicated file.
	if categoryLogsEnabled() {
		catPath, err := categoryLogPath(category)
		if err != nil {
			return err
		}
		if catPath != combinedPath {
			if err := appendLogLine(catPath, logLine); err != nil {
				return err
			}
		}
	}

	// Error-level lines are always mirrored to the dedicated error log, so
	// operators have a single place to inspect SQL/DB and other failures without
	// having to run the binary in the console.
	if isErr {
		errPath, err := errorLogPath()
		if err == nil && errPath != combinedPath {
			_ = appendLogLine(errPath, logLine)
		}
	}
	return nil
}

// writeSlogLine routes a log/slog record through the existing file + syslog
// writers (OPT4/F25): the line is written to the combined/category files (and
// mirrored to the dedicated error log when the level is error) and forwarded to
// syslog with the explicit level. The category is passed in explicitly, derived
// from the raw message's "[MARKER]" prefix.
func writeSlogLine(line string, cat Category, level slog.Level) error {
	isErr := level >= slog.LevelError
	if err := writeFileLineWithError(line, cat, isErr); err != nil {
		return err
	}
	enqueueSyslogLevel(line, level)
	return nil
}

// errorLevelRe matches error-level tokens (case-insensitively, at word
// boundaries) used to decide whether a log line is an error. It deliberately
// avoids generic words so informational ("INFO [HTTP] ... 200") or warning-only
// lines do not pollute the error log.
var errorLevelRe = regexp.MustCompile(`(?i)(\berror\b|\bfail\w*\b|\bunable\b|\bcould not\b|\brefused\b|\bdenied\b|\bexception\b|\bpanic\b|\binvalid\b|\bmissing\b|\bcannot\b)`)

// isErrorLevelMessage reports whether a log message is an error (SQL/DB error,
// failed operation, refusal, exception, ...). Used to route lines to the
// dedicated error log.
func isErrorLevelMessage(message string) bool {
	return errorLevelRe.MatchString(message)
}

// appendLogLine writes a line (already formatted and sanitized) to a log file,
// first applying rotation if necessary.
func appendLogLine(logPath, logLine string) error {
	if err := rotateLogIfNeeded(logPath); err != nil {
		return err
	}
	// SAST (Aikido #nosec): "file inclusion" below is NOT applicable. logPath is
	// always a server-determined path: filepath.Join(dir(ExePath()), fixed
	// name) from currentLogPath/errorLogPath/categoryLogPath. ExePath is
	// os.Executable() (the running binary), so the path never comes from
	// attacker input. Kept as documentational suppression; see Aikido.
	// nosec
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("[LOG] Unable to open the log file: %v", err)
	}
	defer f.Close()
	if _, err := f.WriteString(logLine); err != nil {
		return fmt.Errorf("[LOG] Unable to write to the log file: %v", err)
	}
	return nil
}

func rotateLogIfNeeded(logPath string) error {
	_, err := rotateAndCleanupIfNeeded(logPath)
	return err
}

func rotateAndCleanupIfNeeded(logPath string) (int, error) {
	enabled, maxLogSizeBytes, _, maxLogAgeDays := logRotationConfig()
	if !enabled {
		return 0, nil
	}

	info, err := os.Stat(logPath)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("[LOG] Unable to check the log file size: %v", err)
	}

	shouldRotateBySize := info.Size() >= maxLogSizeBytes
	ageReference := info.ModTime()
	if firstEntryAt, tsErr := firstLogEntryTimestamp(logPath); tsErr == nil {
		ageReference = firstEntryAt
	}
	shouldRotateByAge := maxLogAgeDays > 0 && time.Since(ageReference) >= time.Duration(maxLogAgeDays)*24*time.Hour

	if !shouldRotateBySize && !shouldRotateByAge {
		// Enforce backup retention even when current log does not rotate.
		deleted, err := cleanupOldLogBackups(logPath)
		if err != nil {
			return deleted, err
		}
		return deleted, nil
	}

	rotatedPath := fmt.Sprintf("%s.%s", logPath, time.Now().Format("20060102-150405"))
	if err := os.Rename(logPath, rotatedPath); err != nil {
		return 0, fmt.Errorf("[LOG] Unable to rotate the log file: %v", err)
	}

	rotationReason := "size"
	if shouldRotateByAge && !shouldRotateBySize {
		rotationReason = "age"
	} else if shouldRotateByAge && shouldRotateBySize {
		rotationReason = "age,size"
	}
	now := time.Now().Format("2006-01-02 15:04:05")
	// SAST (Aikido #nosec): "file inclusion" below is NOT applicable. logPath is
	// a server-determined path (ExePath() dir + fixed log filename) used only
	// to write a rotation notice into the server's own log; it never comes from
	// attacker input. Kept as documentational suppression; see Aikido.
	// nosec
	if f, openErr := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644); openErr == nil {
		_, _ = f.WriteString(fmt.Sprintf("[%s] INFO [LOG ROTATION] Rotation initiated. previous_file=%s reason=%s\n", now, filepath.Base(rotatedPath), rotationReason))
		_ = f.Close()
	}

	deleted, err := cleanupOldLogBackups(logPath)
	if err != nil {
		return deleted, err
	}

	return deleted, nil
}

func cleanupOldLogBackups(logPath string) (int, error) {
	_, _, maxLogBackups, maxLogAgeDays := logRotationConfig()
	deletedCount := 0

	files, err := filepath.Glob(logPath + ".*")
	if err != nil {
		return 0, fmt.Errorf("[LOG] Unable to list the log backups: %v", err)
	}

	// First, delete files older than max age.
	cutoff := time.Now().Add(-time.Duration(maxLogAgeDays) * 24 * time.Hour)
	keptFiles := make([]string, 0, len(files))
	for _, file := range files {
		info, statErr := os.Stat(file)
		if statErr != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
				return deletedCount, fmt.Errorf("[LOG] Unable to remove expired log backup %s: %v", file, err)
			}
			deletedCount++
			continue
		}
		keptFiles = append(keptFiles, file)
	}

	if len(keptFiles) <= maxLogBackups {
		return deletedCount, nil
	}

	sort.Slice(keptFiles, func(i, j int) bool {
		fi, errI := os.Stat(keptFiles[i])
		fj, errJ := os.Stat(keptFiles[j])
		if errI != nil || errJ != nil {
			return keptFiles[i] > keptFiles[j]
		}
		return fi.ModTime().After(fj.ModTime())
	})

	for _, oldFile := range keptFiles[maxLogBackups:] {
		if err := os.Remove(oldFile); err != nil && !os.IsNotExist(err) {
			return deletedCount, fmt.Errorf("[LOG] Unable to remove old log backup %s: %v", oldFile, err)
		}
		deletedCount++
	}

	return deletedCount, nil
}

// RunLogBackupCleanupNow immediately removes the expired/excess rotated log
// files, for the combined log and for each category.
func RunLogBackupCleanupNow() (int, error) {
	logMu.Lock()
	defer logMu.Unlock()

	paths := make([]string, 0, 5)
	combinedPath, err := currentLogPath()
	if err != nil {
		return 0, err
	}
	paths = append(paths, combinedPath)

	if categoryLogsEnabled() {
		for _, cat := range []Category{CategoryUI, CategoryDSC, CategoryScheduler, CategoryCore} {
			p, err := categoryLogPath(cat)
			if err != nil {
				return 0, err
			}
			paths = append(paths, p)
		}
	}

	// The dedicated error log is always rotated/cleaned (it is written
	// unconditionally, independent of disable_category_logs).
	if errPath, err := errorLogPath(); err == nil {
		paths = append(paths, errPath)
	}

	total := 0
	for _, p := range paths {
		deleted, err := rotateAndCleanupIfNeeded(p)
		if err != nil {
			return total, err
		}
		total += deleted
	}
	return total, nil
}

func logRotationConfig() (enabled bool, maxSizeBytes int64, maxBackups int, maxAgeDays int) {
	enabled = true
	maxSizeMB := defaultMaxLogSizeMB
	maxBackups = defaultMaxLogBackups
	maxAgeDays = defaultMaxLogAgeDays

	if cfg := config.Current; cfg != nil {
		legacyDefaults := !cfg.DSCPullServer.EnableLogRotation && cfg.DSCPullServer.LogRotateMaxSizeMB == 0 && cfg.DSCPullServer.LogRotateMaxBackups == 0 && cfg.DSCPullServer.LogRotateMaxAgeDays == 0
		if !legacyDefaults {
			enabled = cfg.DSCPullServer.EnableLogRotation
		}
		if cfg.DSCPullServer.LogRotateMaxSizeMB > 0 {
			maxSizeMB = cfg.DSCPullServer.LogRotateMaxSizeMB
		}
		if cfg.DSCPullServer.LogRotateMaxBackups > 0 {
			maxBackups = cfg.DSCPullServer.LogRotateMaxBackups
		}
		if cfg.DSCPullServer.LogRotateMaxAgeDays > 0 {
			maxAgeDays = cfg.DSCPullServer.LogRotateMaxAgeDays
		}
	}

	maxSizeBytes = int64(maxSizeMB) * 1024 * 1024
	return enabled, maxSizeBytes, maxBackups, maxAgeDays
}

// SanitizeLogMessage neutralizes control characters (line breaks, tabs, etc.)
// to prevent log line injection via user-controlled fields (URL, RemoteAddr,
// author, module names..., and notably the Subject of a DSC client certificate).
func SanitizeLogMessage(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func firstLogEntryTimestamp(logPath string) (time.Time, error) {
	// SAST (Aikido #nosec): "file inclusion" below is NOT applicable. logPath is
	// a server-determined path (ExePath() dir + fixed log filename) read only to
	// timestamp rotation; it never comes from attacker input. Kept as
	// documentational suppression; see Aikido.
	// nosec
	f, err := os.Open(logPath)
	if err != nil {
		return time.Time{}, err
	}
	defer f.Close()

	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "[") {
			continue
		}
		end := strings.Index(line, "]")
		if end <= 1 {
			continue
		}
		raw := line[1:end]
		ts, parseErr := time.ParseInLocation("2006-01-02 15:04:05", raw, time.Local)
		if parseErr != nil {
			continue
		}
		return ts, nil
	}
	if err := s.Err(); err != nil {
		return time.Time{}, err
	}
	return time.Time{}, fmt.Errorf("no parsable log timestamp")
}

// stdLogPrefixRe matches the default Go log prefix added by log.SetFlags
// (log.LstdFlags): "2006/01/02 15:04:05 ". It is stripped before a line is
// written to the file log, which adds its own "[timestamp] " prefix.
var stdLogPrefixRe = regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} `)

// stdLogWriter intercepts the output of the standard "log" package so that
// error-level lines (SQL/DB errors and the like that previously only appeared
// on the console) are captured in dsc-pull-server-error.log, while every line
// is still written to stderr (console) unchanged.
type stdLogWriter struct{}

func (stdLogWriter) Write(p []byte) (int, error) {
	// Preserve the original console behaviour (route to stderr as before).
	_, _ = os.Stderr.Write(p)
	for _, line := range strings.Split(string(p), "\n") {
		msg := strings.TrimSpace(stdLogPrefixRe.ReplaceAllString(line, ""))
		if msg == "" {
			continue
		}
		if isErrorLevelMessage(msg) {
			_ = writeErrorLine(msg)
		}
	}
	return len(p), nil
}

// writeErrorLine writes a line to the dedicated error log
// (dsc-pull-server-error.log), formatted and sanitized like the other logs.
// Used by the standard-log router, which is not routed through writeFileLine.
func writeErrorLine(message string) error {
	logMu.Lock()
	defer logMu.Unlock()

	now := time.Now().Format("2006-01-02 15:04:05")
	logLine := fmt.Sprintf("[%s] %s\n", now, SanitizeLogMessage(message))

	errPath, err := errorLogPath()
	if err != nil {
		return err
	}
	return appendLogLine(errPath, logLine)
}

// RedirectStdLog routes the standard "log" package (log.Printf / log.Println /
// log.Fatalf) so that error-level messages — which previously only appeared on
// the console — are also captured in dsc-pull-server-error.log. Call once at
// startup, before the server starts.
func RedirectStdLog() {
	log.SetOutput(stdLogWriter{})
}
