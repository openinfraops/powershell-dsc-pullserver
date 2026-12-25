//go:build windows

package pendingkey

import (
	"fmt"
	"syscall"
	"unsafe"
)

// Machine DPAPI (CryptProtectData / CryptUnprotectData). The key is sealed for
// the machine (CRYPTPROTECT_LOCAL_MACHINE), so any process on the node could
// open it; the file ACL (SYSTEM/Administrators) and the protected directory
// restrict that to the service. VERIFY(WP1): that the machine-scope flag is
// honoured and the blob cannot be opened by a non-privileged user.

var (
	crypt32                = syscall.NewLazyDLL("crypt32.dll")
	procCryptProtectData   = crypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = crypt32.NewProc("CryptUnprotectData")
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	procLocalFree          = kernel32.NewProc("LocalFree")
)

const (
	cryptProtectUIForbidden  = 0x1
	cryptProtectLocalMachine = 0x4
)

// dataBlob is the WIN32 DATA_BLOB structure.
type dataBlob struct {
	cbData uint32
	pbData *byte
}

// machineProtector seals and opens blobs with machine-scope DPAPI.
type machineProtector struct{}

// NewMachineProtector returns the Windows machine-DPAPI protector.
func NewMachineProtector() Protector { return machineProtector{} }

// Protect seals plaintext with machine-scope DPAPI.
func (machineProtector) Protect(plain []byte) ([]byte, error) {
	var in dataBlob
	in.cbData = uint32(len(plain))
	if len(plain) > 0 {
		in.pbData = &plain[0]
	}
	var out dataBlob
	r, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0,
		0,
		0,
		0,
		cryptProtectUIForbidden|cryptProtectLocalMachine,
		uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 {
		return nil, fmt.Errorf("CryptProtectData: %v", err)
	}
	defer freeBlob(&out)
	return bytesFromBlob(&out), nil
}

// Unprotect opens a machine-DPAPI blob.
func (machineProtector) Unprotect(blob []byte) ([]byte, error) {
	var in dataBlob
	in.cbData = uint32(len(blob))
	if len(blob) > 0 {
		in.pbData = &blob[0]
	}
	var out dataBlob
	r, _, err := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0,
		0,
		0,
		0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 {
		return nil, fmt.Errorf("CryptUnprotectData: %v", err)
	}
	defer freeBlob(&out)
	return bytesFromBlob(&out), nil
}

// freeBlob releases a blob returned by CryptProtectData/CryptUnprotectData.
func freeBlob(b *dataBlob) {
	if b != nil && b.pbData != nil {
		procLocalFree.Call(uintptr(unsafe.Pointer(b.pbData)))
		b.pbData = nil
		b.cbData = 0
	}
}

// bytesFromBlob copies a blob into a Go byte slice.
func bytesFromBlob(b *dataBlob) []byte {
	if b == nil || b.pbData == nil || b.cbData == 0 {
		return nil
	}
	out := make([]byte, b.cbData)
	copy(out, unsafe.Slice(b.pbData, b.cbData))
	return out
}
