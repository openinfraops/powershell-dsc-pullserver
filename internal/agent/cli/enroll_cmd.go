package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/enrol"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// envAgentKey is the environment variable that may carry the registration key.
// It is cleared immediately after it is read.
const envAgentKey = "DSC_AGENT_KEY"

// maxKeyBytes bounds a registration key read from stdin.
const maxKeyBytes = 1 << 12

func (a *App) runEnroll(args []string) int {
	cancel := false
	keyFile := ""
	for _, arg := range args {
		switch {
		case arg == "--cancel":
			cancel = true
		case strings.HasPrefix(arg, "--key-file="):
			keyFile = strings.TrimPrefix(arg, "--key-file=")
		case arg == "--key-file":
			// handled by next arg below
		}
	}

	if cancel {
		if err := a.enrolmentStore().Clear(); err != nil {
			a.errorf("enroll --cancel: %v", err)
			return 1
		}
		fmt.Fprintln(a.Stdout, "enrolment cancelled")
		return 0
	}

	// Resolve --key-file given as two separate arguments.
	if keyFile == "" {
		for i, arg := range args {
			if arg == "--key-file" && i+1 < len(args) {
				keyFile = args[i+1]
			}
		}
	}

	// Check the LCM before the key is read, so that a one-shot key file is not
	// consumed for nothing (F5).
	ctx, cancelCtx := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancelCtx()
	switch status, err := a.checkLcm(ctx); status {
	case state.LCMNeutral:
	case state.LCMNotNeutral:
		a.errorf("enroll: the LCM is not neutral; %s first", neutraliseHint)
		return 1
	default:
		a.errorf("enroll: cannot read the LCM: %v", err)
		return 1
	}

	key, cleanup, err := a.readRegistrationKey(keyFile)
	if err != nil {
		a.errorf("enroll: %v", err)
		return 1
	}

	// Attempt registration immediately (WP1). The key is stored as a pending
	// DPAPI blob only if registration does not succeed yet; on success it is
	// destroyed and the node is recorded as enrolled (§7.2).
	res, rerr := a.attemptEnrol(ctx, key)
	if rerr == nil && res.Outcome == enrol.OutcomeEnrolled {
		if err := cleanup(); err != nil {
			a.errorf("enroll: warning: %v", err)
		}
		if err := a.completeEnrolment(res.AgentID); err != nil {
			a.errorf("enroll: %v", err)
			return 1
		}
		fmt.Fprintln(a.Stdout, "enrolment successful")
		return 0
	}

	// Not enrolled yet: keep the protected pending key for the service to retry.
	if err := a.enrolmentStore().Set(key); err != nil {
		a.errorf("enroll: %v", err)
		return 1
	}
	if err := cleanup(); err != nil {
		// The key was stored; report the cleanup failure but do not fail.
		a.errorf("enroll: warning: %v", err)
	}
	reason := res.Outcome.String()
	if rerr != nil {
		reason += ": " + logx.Escape(rerr.Error())
	}
	a.errorf("enroll: not enrolled yet (%s)", reason)
	fmt.Fprintln(a.Stdout, "registration key received; enrolment pending (service will retry)")
	return 0
}

// readRegistrationKey acquires the key from a one-shot file, from the
// environment, or from stdin, and returns a cleanup func that deletes the file
// or clears the env var.
func (a *App) readRegistrationKey(keyFile string) ([]byte, func() error, error) {
	if keyFile != "" {
		data, err := a.ReadFile(keyFile)
		if err != nil {
			return nil, nil, fmt.Errorf("read key file %q: %w", keyFile, err)
		}
		key := bytes.TrimSpace(data)
		if len(key) == 0 {
			return nil, nil, fmt.Errorf("key file %q is empty", keyFile)
		}
		return key, func() error {
			if err := a.RemoveFile(keyFile); err != nil {
				return fmt.Errorf("could not delete key file %q: %v", keyFile, err)
			}
			return nil
		}, nil
	}

	if v := a.Env(envAgentKey); v != "" {
		key := bytes.TrimSpace([]byte(v))
		if len(key) == 0 {
			return nil, nil, fmt.Errorf("%s is empty", envAgentKey)
		}
		return key, func() error {
			return a.SetEnv(envAgentKey)
		}, nil
	}

	key, err := a.readStdinKey()
	if err != nil {
		return nil, nil, err
	}
	return key, func() error { return nil }, nil
}

// readStdinKey reads a bounded registration key from standard input.
func (a *App) readStdinKey() ([]byte, error) {
	if a.Stdin == nil {
		return nil, fmt.Errorf("no registration key provided (need --key-file, %s, or stdin)", envAgentKey)
	}
	data, err := io.ReadAll(io.LimitReader(a.Stdin, maxKeyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read key from stdin: %w", err)
	}
	key := bytes.TrimSpace(data)
	if len(key) == 0 {
		return nil, fmt.Errorf("no registration key on stdin")
	}
	if len(key) > maxKeyBytes {
		return nil, fmt.Errorf("registration key too large")
	}
	return key, nil
}
