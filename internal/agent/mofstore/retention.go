package mofstore

import (
	"os"
	"path/filepath"
	"sort"
)

// Prune keeps at most Keep version directories for a
// configuration and deletes the older ones, so a node does not accumulate every
// version it has ever pulled (brief §7.4 retention). The currently-applied
// checksum (applied) is always retained, and the kept set is the most-recently-written
// versions. It is a best-effort cleanup: a deletion failure is logged and never
// aborts the run.
func (s *Store) Prune(configName, applied string) {
	keep := s.Keep
	if keep < 1 {
		keep = 1
	}
	dir, err := s.Layout.ConfigDir(configName)
	if err != nil {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}

	// Order by modification time, newest first, so the newest versions are kept.
	versions := make([]os.DirEntry, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			versions = append(versions, entry)
		}
	}
	sort.Slice(versions, func(i, j int) bool {
		di, _ := versions[i].Info()
		dj, _ := versions[j].Info()
		if di == nil || dj == nil {
			// Fall back to a lexical order when stat fails (defensive; a version
			// directory is a checksum that stat should always succeed for).
			return versions[i].Name() > versions[j].Name()
		}
		return di.ModTime().After(dj.ModTime())
	})

	// Select at most `keep` total versions, always including the applied one, so
	// the "current + previous" pair survives a prune (brief §7.4). Newest first.
	kept := map[string]bool{}
	if applied != "" {
		kept[applied] = true
	}
	for _, entry := range versions {
		if len(kept) >= keep {
			break
		}
		if kept[entry.Name()] {
			continue // the applied version is already retained
		}
		kept[entry.Name()] = true
	}

	for _, entry := range versions {
		if kept[entry.Name()] {
			continue
		}
		if err := RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
			s.info("retention", "could not remove old version", map[string]any{
				"config_name": configName,
				"version":     entry.Name(),
				"error":       err.Error(),
			})
		}
	}
}
