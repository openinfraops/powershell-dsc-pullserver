//go:build windows

package diag

import (
	"context"
	"fmt"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

// windowsEventLogReader reads the most recent Error events from the
// Microsoft-Windows-DSC/Operational channel. VERIFY(D6): confirm the channel
// name and the Error level filter against a real node's DSC operational log
// (lab). It is Windows-only; off Windows the D6 check uses an empty reader.
type windowsEventLogReader struct{}

func newEventLogReader() EventLogReader { return windowsEventLogReader{} }

func (windowsEventLogReader) Read(ctx context.Context, max int) ([]string, error) {
	if max <= 0 {
		max = 10
	}
	return readDscOperationalLog(max)
}

const (
	dscOpChannel    = `Microsoft-Windows-DSC/Operational`
	errorLevelQuery = `*[System[(Level=2)]]`
	evtQueryChannel = 0x1
	evtQueryReverse = 0x2
	evtRenderXML    = 1
	errNoMoreItems  = syscall.Errno(259) // ERROR_NO_MORE_ITEMS
)

// readDscOperationalLog queries the DSC operational channel for the most recent
// Error events and returns their raw XML, newest first, capped at max.
func readDscOperationalLog(max int) ([]string, error) {
	p, err := syscall.UTF16PtrFromString(dscOpChannel)
	if err != nil {
		return nil, err
	}
	q, err := syscall.UTF16PtrFromString(errorLevelQuery)
	if err != nil {
		return nil, err
	}
	h, _, callErr := procEvtQuery.Call(0, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(q)), evtQueryChannel|evtQueryReverse)
	if h == 0 {
		if callErr == syscall.Errno(0) {
			callErr = errNoMoreItems
		}
		return nil, callErr
	}
	defer procEvtClose.Call(h)

	var out []string
	var events [16]uintptr
	for len(out) < max {
		var returned uint32
		ok, _, callErr := procEvtNext.Call(h, uintptr(len(events)), uintptr(unsafe.Pointer(&events[0])), 0, 0, uintptr(unsafe.Pointer(&returned)))
		if ok == 0 {
			if callErr == syscall.Errno(0) || callErr == errNoMoreItems {
				break // drained
			}
			return nil, callErr
		}
		for i := uint32(0); i < returned && len(out) < max; i++ {
			xml, err := renderDscEvent(events[i])
			procEvtClose.Call(events[i])
			if err != nil {
				continue
			}
			out = append(out, truncateForLog(xml))
		}
	}
	return out, nil
}

// renderDscEvent renders a single event handle as XML.
func renderDscEvent(h uintptr) (string, error) {
	var used, props uint32
	procEvtRender.Call(0, h, evtRenderXML, 0, 0, uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
	if used == 0 {
		return "", fmt.Errorf("diag: no rendered XML")
	}
	buf := make([]byte, used)
	ok, _, callErr := procEvtRender.Call(0, h, evtRenderXML, uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
	if ok == 0 {
		return "", callErr
	}
	// The renderer returns a UTF-16LE XML string.
	u := utf16FromBytes(buf)
	return string(utf16.Decode(u)), nil
}

func utf16FromBytes(b []byte) []uint16 {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return u
}

// truncateForLog caps a rendered event so a diagnostic line stays bounded.
func truncateForLog(s string) string {
	const max = 2000
	if len(s) <= max {
		return s
	}
	return s[:max]
}

var (
	// Evt query/render/close from wevtapi.dll. These are read-only.
	procEvtQuery  = newEvtProc("EvtQuery")
	procEvtNext   = newEvtProc("EvtNext")
	procEvtRender = newEvtProc("EvtRender")
	procEvtClose  = newEvtProc("EvtClose")
)

func newEvtProc(name string) *syscall.LazyProc {
	return syscall.NewLazyDLL("wevtapi.dll").NewProc(name)
}
