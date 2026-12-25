package engine

import (
	"fmt"
	"sort"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/dscpm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/names"
)

// The answers of the server to GetDscAction.

// serverRefused reports whether err is a pull-refusal from the server (a 4xx
// on a DSC request). A quarantined, trashed, pending-reregistration or gated
// node answers 401/403/404; the agent must treat a non-2xx as "no change, retry
// next cycle" and never delete or rewrite local state (R4). It follows the wrap
// chain, so a wrapped dscpm error is still recognised.
func serverRefused(err error) bool {
	code := dscpm.HTTPStatus(err)
	return code >= 400 && code < 500
}

// several reports whether the server returned more than one configuration name.
func several(details []ActionDetail) bool {
	for _, d := range details {
		if d.ConfigurationName != details[0].ConfigurationName {
			return true
		}
	}
	return false
}

// unknownStatusValues returns the distinct unknown status values in the response,
// each escaped, so the caller can log warn-once per value (R2).
func unknownStatusValues(details []ActionDetail) []string {
	seen := unknownActionStatuses(details)
	out := make([]string, 0, len(seen))
	for v := range seen {
		out = append(out, logx.Escape(v))
	}
	sort.Strings(out)
	return out
}

// shouldApply reports whether a detail requires an apply. Only a
// "GetConfiguration" status does (R2): "OK" and "NoAction" never apply, and any
// other value is treated as "do not apply" (the caller logs it and adds a report
// marker, never applying on an unknown status — review B3).
func (e *Engine) shouldApply(d ActionDetail) bool {
	return d.Status == "GetConfiguration"
}

// classifyStatus reports whether a detail status is a known "no-action" value.
// An unknown status is any value that is not GetConfiguration (apply), OK,
// NoAction or empty (the latter two are a no-action, not an error).
func isKnownNoAction(status string) bool {
	switch status {
	case "", "OK", "NoAction":
		return true
	default:
		return false
	}
}

// unknownActionStatuses returns the distinct unknown status values in a response,
// keyed for warn-once-per-value logging and the report marker (R2).
func unknownActionStatuses(details []ActionDetail) map[string]bool {
	seen := map[string]bool{}
	for _, d := range details {
		if d.Status == "GetConfiguration" || isKnownNoAction(d.Status) {
			continue
		}
		if d.Status != "" {
			seen[d.Status] = true
		}
	}
	return seen
}

// validateActionNames rejects a GetDscAction response whose configuration names
// are not valid identifiers. An invalid name means the server (or a MITM) is not
// trustworthy: the caller changes nothing and downloads nothing (R1).
func validateActionNames(action *ActionResponse) error {
	for _, d := range action.Details {
		if err := names.ConfigName(d.ConfigurationName); err != nil {
			return fmt.Errorf("engine: server returned an invalid configuration name %q", d.ConfigurationName)
		}
	}
	return nil
}
