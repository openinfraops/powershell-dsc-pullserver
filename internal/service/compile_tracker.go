package service

import (
	"strings"
	"sync"
	"time"
)

var (
	compileMu       sync.Mutex
	activeCompiles  = make(map[string]chan struct{})
)

// MarkNodeCompileStart signals that a compilation is starting for nodeName and
// returns a function to call at the end to release any pending
// WaitForNodeCompile calls. Key is case-insensitive and without spaces.
func MarkNodeCompileStart(nodeName string) func() {
	key := strings.ToLower(strings.TrimSpace(nodeName))
	ch := make(chan struct{})
	compileMu.Lock()
	activeCompiles[key] = ch
	compileMu.Unlock()
	return func() {
		compileMu.Lock()
		if c, ok := activeCompiles[key]; ok && c == ch {
			close(ch)
			delete(activeCompiles, key)
		}
		compileMu.Unlock()
	}
}

// WaitForNodeCompile blocks until the in-progress compilation for nodeName
// finishes (or until timeout). Returns immediately if there is no compilation
// in progress for this node, or if nodeName is empty.
func WaitForNodeCompile(nodeName string, timeout time.Duration) {
	key := strings.ToLower(strings.TrimSpace(nodeName))
	if key == "" {
		return
	}
	compileMu.Lock()
	ch, ok := activeCompiles[key]
	compileMu.Unlock()
	if !ok {
		return
	}
	select {
	case <-ch:
	case <-time.After(timeout):
	}
}
