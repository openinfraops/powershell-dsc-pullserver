package logx

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Tail returns the last n JSON log lines across the current log file and its
// rotated predecessors (path, path.1, ...), oldest first. It is used by
// `dsc-agent logs --tail` and is read-only. A line that is not valid JSON (a
// partial write at the moment of rotation, for example) is skipped rather than
// rendered, so an operator never sees a fragment as a log line.
//
// n <= 0 falls back to a small default (10). Missing or unreadable files are
// not an error: the command reports the lines it could read and the caller
// decides whether the absence of a log is itself notable.
func Tail(path string, n int) ([]string, error) {
	if n <= 0 {
		n = 10
	}
	// Collect the file names from newest (path) to oldest (path.N). Stop at the
	// first gap so a missing rotation file never aborts the read.
	files := []string{path}
	for i := 1; ; i++ {
		cand := fmt.Sprintf("%s.%d", path, i)
		if _, err := os.Stat(cand); err != nil {
			break
		}
		files = append(files, cand)
	}

	var lines []string
	for _, f := range files { // newest first
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		parts := bytes.Split(data, []byte("\n"))
		// Iterate from the end of the file so the newest line of this file is
		// collected first; accumulate until we have n lines overall.
		for i := len(parts) - 1; i >= 0; i-- {
			line := strings.TrimSpace(string(parts[i]))
			if line == "" || !json.Valid([]byte(line)) {
				continue
			}
			lines = append(lines, line)
			if len(lines) >= n {
				break
			}
		}
		if len(lines) >= n {
			break
		}
	}

	// Reverse so the returned slice is oldest -> newest.
	out := make([]string, len(lines))
	for i, l := range lines {
		out[len(lines)-1-i] = l
	}
	return out, nil
}
