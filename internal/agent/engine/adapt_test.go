package engine

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/psrun"
	"github.com/openinfraops/powershell-dsc-pullserver/test/agent-scripts/pstest"
)

// scriptReturning is a Scripter whose PowerShell prints out and exits with code.
func scriptReturning(t *testing.T, out string, code string) Scripter {
	t.Helper()
	shell := pstest.Shell(t)
	r := psrun.New(time.Minute)
	r.SetScriptDir(t.TempDir())
	r.SetCommand(func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		return exec.CommandContext(ctx, shell, "-NoProfile", "-NonInteractive", "-Command",
			"[Console]::Out.Write('"+out+"'); [Console]::Error.Write('why'); exit "+code)
	})
	return NewScripter(r)
}

func TestScriptExitCodeIsNeverIgnored(t *testing.T) {
	ctx := context.Background()
	good := `{"Status":"Success","Warnings":[],"RebootRequested":false,"Errors":[],"StatusData":[]}`
	res, err := scriptReturning(t, good, "1").Apply(ctx, "/run")
	if err != nil || res.Status != "Failure" || len(res.Errors) == 0 {
		t.Fatalf("apply with exit code 1 = %+v, %v; want a failure", res, err)
	}
	res, err = scriptReturning(t, "", "1").Apply(ctx, "/run")
	if err != nil || res.Status != "Failure" || !strings.Contains(strings.Join(res.Errors, " "), "why") {
		t.Fatalf("apply without JSON = %+v, %v; want a failure with the stderr", res, err)
	}
	if _, err := scriptReturning(t, "", "1").TestState(ctx); err == nil || !strings.Contains(err.Error(), "why") {
		t.Fatalf("test-state with exit code 1: err = %v, want the stderr", err)
	}
	if _, err := scriptReturning(t, "", "1").Report(ctx); err == nil || !strings.Contains(err.Error(), "why") {
		t.Fatalf("report with exit code 1: err = %v, want the stderr", err)
	}
}

func TestScriptFieldOfWrongTypeIsAnError(t *testing.T) {
	ctx := context.Background()
	for _, out := range []string{
		`{"Status":"Success","Warnings":[],"RebootRequested":"no","Errors":[],"StatusData":[]}`,
		`{"Status":"Success","Warnings":[],"RebootRequested":false,"Errors":[],"StatusData":[{"MetaData":""}]}`,
		`{"Status":"Success","Warnings":[],"RebootRequested":false,"Errors":"x","StatusData":[]}`,
		`{"Status":"Success","Warnings":[],"RebootRequested":false,"Errors":[]}`,
	} {
		if res, err := scriptReturning(t, out, "0").Apply(ctx, "/run"); err == nil {
			t.Errorf("Apply(%s) = %+v, want an error", out, res)
		}
	}
	if _, err := scriptReturning(t, `{"InDesiredState":true,"ResourcesInDesiredState":[1],"ResourcesNotInDesiredState":[]}`, "0").TestState(ctx); err == nil {
		t.Error("TestState with a resource that is not an object: want an error")
	}
}
