package logs

import (
	"bufio"
	"fmt"
	"go-dsc-pull/internal/global"
	"go-dsc-pull/utils"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxLogSizeMB  = 10
	defaultMaxLogBackups = 5
	defaultMaxLogAgeDays = 30
)

var logMu sync.Mutex

// Category identifie un flux de log logique, utilisé pour router chaque message
// vers un fichier dédié tout en conservant le log combiné.
type Category string

const (
	CategoryUI        Category = "ui"
	CategoryDSC       Category = "dsc"
	CategoryScheduler Category = "scheduler"
	CategoryCore      Category = "core"
)

// categoryMarkers associe un marqueur de préfixe (comparé sans distinction de
// casse, n'importe où dans le message) à sa catégorie. Les marqueurs les plus
// spécifiques précèdent les plus génériques (ex. "[DSC CORE SERVER]" avant
// "[DSC]") pour éviter les faux positifs.
var categoryMarkers = []struct {
	marker   string
	category Category
}{
	// Tâches planifiées (scheduler).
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

	// Interface web / API.
	{marker: "[HTTP]", category: CategoryUI},
	{marker: "[DSC WEBUI]", category: CategoryUI},
	{marker: "[API]", category: CategoryUI},
	{marker: "[SEARCH]", category: CategoryUI},
	{marker: "[ABOUT]", category: CategoryUI},
	{marker: "[SAML]", category: CategoryUI},

	// Protocole DSC côté nœud.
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

// classifyMessage détermine la catégorie d'un message à partir de son préfixe.
// Les messages sans marqueur reconnu vont dans le bucket "core".
func classifyMessage(msg string) Category {
	upper := strings.ToUpper(msg)
	for _, m := range categoryMarkers {
		if strings.Contains(upper, m.marker) {
			return m.category
		}
	}
	return CategoryCore
}

// categoryLogPath renvoie le chemin du fichier de log dédié à une catégorie.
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
	default:
		return filepath.Join(dir, "dsc-pull-server.log"), nil
	}
}

// categoryLogsEnabled indique si les fichiers de log par catégorie sont écrits
// en plus du log combiné. Activé par défaut ; désactivable via
// dsc_pull_server.disable_category_logs=true.
func categoryLogsEnabled() bool {
	cfg := global.AppConfig
	if cfg == nil {
		return true
	}
	return !cfg.DSCPullServer.DisableCategoryLogs
}

func currentLogPath() (string, error) {
	exePath, err := utils.ExePath()
	if err != nil {
		return "", fmt.Errorf("[LOG] Impossible de localiser l'exécutable: %v", err)
	}
	return filepath.Join(filepath.Dir(exePath), "dsc-pull-server.log"), nil
}

// WriteLogFile écrit un message dans le fichier de log local (à côté du binaire)
// puis le transmet à syslog (si activé). La catégorie du message est déduite de
// son préfixe (classifyMessage). L'envoi syslog est non bloquant : un serveur
// syslog lent ou injoignable n'affecte jamais l'écriture locale ni les requêtes.
func WriteLogFile(message string) error {
	err := writeFileLine(message, classifyMessage(message))
	enqueueSyslogFromMessage(message)
	return err
}

// WriteLogFileCategory écrit un message dans le fichier de log combiné et dans le
// fichier dédié à la catégorie fournie, sans passer par la classification par
// marqueur. Permet de router explicitement une ligne (ex. les accès HTTP du
// serveur DSC core vers dsc-pull-server-dsc.log) indépendamment de son préfixe.
func WriteLogFileCategory(message string, category Category) error {
	err := writeFileLine(message, category)
	enqueueSyslogFromMessage(message)
	return err
}

// writeFileLineClassified écrit une ligne dont la catégorie est déduite de son
// préfixe (classifyMessage), sans renvoyer vers syslog. Équivalent de
// WriteLogFile sans l'émission syslog.
func writeFileLineClassified(message string) error {
	return writeFileLine(message, classifyMessage(message))
}

// writeFileLine écrit une ligne (formatée et assainie) dans le log combiné et
// dans le fichier dédié à la catégorie donnée, sans renvoyer vers syslog.
// Utilisé par WriteLogFile, WriteLogFileCategory et par les avertissements
// internes syslog (pour éviter toute boucle de ré-injection).
func writeFileLine(message string, category Category) error {
	logMu.Lock()
	defer logMu.Unlock()

	now := time.Now().Format("2006-01-02 15:04:05")
	logLine := fmt.Sprintf("[%s] %s\n", now, SanitizeLogMessage(message))

	// Le log combiné est toujours écrit (rétrocompatibilité, outillage existant).
	combinedPath, err := currentLogPath()
	if err != nil {
		return err
	}
	if err := appendLogLine(combinedPath, logLine); err != nil {
		return err
	}

	// Selon la catégorie fournie, on écrit aussi le fichier dédié.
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
	return nil
}

// appendLogLine écrit une ligne (déjà formatée et assainie) dans un fichier de
// log, en appliquant d'abord la rotation si nécessaire.
func appendLogLine(logPath, logLine string) error {
	if err := rotateLogIfNeeded(logPath); err != nil {
		return err
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("[LOG] Impossible d'ouvrir le fichier log: %v", err)
	}
	defer f.Close()
	if _, err := f.WriteString(logLine); err != nil {
		return fmt.Errorf("[LOG] Impossible d'écrire dans le fichier log: %v", err)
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
		return 0, fmt.Errorf("[LOG] Impossible de vérifier la taille du fichier log: %v", err)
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
		return 0, fmt.Errorf("[LOG] Impossible de faire la rotation du fichier log: %v", err)
	}

	rotationReason := "size"
	if shouldRotateByAge && !shouldRotateBySize {
		rotationReason = "age"
	} else if shouldRotateByAge && shouldRotateBySize {
		rotationReason = "age,size"
	}
	now := time.Now().Format("2006-01-02 15:04:05")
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
		return 0, fmt.Errorf("[LOG] Impossible de lister les backups de logs: %v", err)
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
				return deletedCount, fmt.Errorf("[LOG] Impossible de supprimer le backup de log expiré %s: %v", file, err)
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
			return deletedCount, fmt.Errorf("[LOG] Impossible de supprimer l'ancien backup de log %s: %v", oldFile, err)
		}
		deletedCount++
	}

	return deletedCount, nil
}

// RunLogBackupCleanupNow supprime immédiatement les fichiers de log tournés
// expirés/excédentaires, pour le log combiné et pour chaque catégorie.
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

	if cfg := global.AppConfig; cfg != nil {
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

// SanitizeLogMessage neutralise les caractères de contrôle (retours à la ligne,
// tabulations, etc.) afin d'empêcher l'injection de lignes de log via des
// champs contrôlés par l'utilisateur (URL, RemoteAddr, auteur, noms de modules…,
// et notamment le Subject d'un certificat client DSC).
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
