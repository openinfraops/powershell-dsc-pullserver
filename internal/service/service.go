package service

import (
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
)

// WriteServiceLog writes a message to a log file next to the binary
func WriteServiceLog(message string) {
	logs.Infof("%s", message)
}

// ServiceName is the Windows SCM service name registered by the executable.
// It MUST stay in sync with the service name used by the install/update/uninstall
// scripts (scripts/*-windows.ps1) and the installation guide (doc/installation.md),
// which create/stop/delete the service under this name.
const ServiceName = "DSC-Console"
