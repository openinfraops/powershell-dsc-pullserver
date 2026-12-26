package engine

import (
	"context"
	"fmt"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/dscpm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/psrun"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/report"
)

// pullAdapter adapts a *dscpm.Client to the Puller interface for the engine. It
// translates the engine's wire-neutral types to the dscpm request/response
// types and back.
type pullAdapter struct {
	c *dscpm.Client
}

// NewPuller wraps a dscpm.Client as a Puller for the engine.
func NewPuller(c *dscpm.Client) Puller {
	return &pullAdapter{c: c}
}

func (p *pullAdapter) GetDscAction(ctx context.Context, agentID string, statuses []ClientStatus) (*ActionResponse, error) {
	req := make([]dscpm.ClientStatus, 0, len(statuses))
	for _, s := range statuses {
		req = append(req, dscpm.ClientStatus{
			Checksum:          s.Checksum,
			ChecksumAlgorithm: s.ChecksumAlgorithm,
			ConfigurationName: s.ConfigurationName,
		})
	}
	resp, _, err := p.c.GetDscAction(ctx, agentID, req)
	if err != nil {
		return nil, err
	}
	out := &ActionResponse{NodeStatus: resp.NodeStatus}
	for _, d := range resp.Details {
		out.Details = append(out.Details, ActionDetail{ConfigurationName: d.ConfigurationName, Status: d.Status})
	}
	return out, nil
}

func (p *pullAdapter) ConfigurationContent(ctx context.Context, agentID, configName string) ([]byte, string, error) {
	data, hdr, err := p.c.ConfigurationContent(ctx, agentID, configName)
	if err != nil {
		return nil, "", err
	}
	checksum, err := dscpm.VerifyChecksum(data, hdr)
	if err != nil {
		return nil, "", err
	}
	return data, checksum, nil
}

func (p *pullAdapter) ModuleContent(ctx context.Context, moduleName, moduleVersion, checksum string) ([]byte, string, error) {
	data, hdr, err := p.c.ModuleContent(ctx, moduleName, moduleVersion, checksum)
	if err != nil {
		return nil, "", err
	}
	verified, err := dscpm.VerifyChecksum(data, hdr)
	if err != nil {
		return nil, "", err
	}
	return data, verified, nil
}

func (p *pullAdapter) SendReport(ctx context.Context, agentID string, rep report.WireReport) error {
	dsc := dscpm.Report{
		JobId:               rep.JobId,
		OperationType:       rep.OperationType,
		RefreshMode:         rep.RefreshMode,
		Status:              rep.Status,
		ReportFormatVersion: rep.ReportFormatVersion,
		StartTime:           rep.StartTime,
		EndTime:             rep.EndTime,
		RebootRequested:     rep.RebootRequested,
		Errors:              rep.Errors,
		StatusData:          rep.StatusData,
	}
	for _, kv := range rep.AdditionalData {
		dsc.AdditionalData = append(dsc.AdditionalData, dscpm.KeyValue{Key: kv.Key, Value: kv.Value})
	}
	_, err := p.c.SendReport(ctx, agentID, dsc)
	return err
}

// scriptAdapter adapts a *psrun.Runner to the Scripter interface.
type scriptAdapter struct {
	r *psrun.Runner
}

// NewScripter wraps a psrun.Runner as a Scripter for the engine.
func NewScripter(r *psrun.Runner) Scripter {
	return &scriptAdapter{r: r}
}

// Apply runs apply.ps1 against the per-run directory. A non-zero exit code is
// always a failure, whatever the JSON says; without JSON the escaped stderr is
// the reason. The error return is for a script that could not be run or whose
// output breaks the contract. -Force is always passed: an apply can be refused while
// the LCM holds a pending configuration.
func (s *scriptAdapter) Apply(ctx context.Context, runDir string) (ApplyResult, error) {
	res, err := s.r.Run(ctx, psrun.Script{Name: "apply", Args: []string{"-RunDir", runDir, "-Force"}})
	if err != nil {
		return ApplyResult{}, err
	}
	if res.ExitCode != 0 && res.Value == nil {
		return ApplyResult{Status: report.StatusFailed, Errors: []string{scriptFailure("apply", res).Error()}}, nil
	}
	f := scriptFields{script: "apply", v: res.Value}
	out := ApplyResult{
		Status:          f.str("Status"),
		RebootRequested: f.boolean("RebootRequested"),
		Errors:          f.strings("Errors"),
		StatusData:      f.strings("StatusData"),
		Warnings:        f.strings("Warnings"),
	}
	if f.err != nil {
		return ApplyResult{}, f.err
	}
	if res.ExitCode != 0 {
		out.Status = report.StatusFailed
		out.Errors = append(out.Errors, fmt.Sprintf("the apply script exited with code %d", res.ExitCode))
	}
	return out, nil
}

// TestState runs test-state.ps1. A non-zero exit code means that the check could
// not run: it is an error, never "out of the desired state".
func (s *scriptAdapter) TestState(ctx context.Context) (TestResult, error) {
	res, err := s.r.Run(ctx, psrun.Script{Name: "test-state", Args: []string{"-Json"}})
	if err != nil {
		return TestResult{}, err
	}
	if res.ExitCode != 0 {
		return TestResult{}, scriptFailure("test-state", res)
	}
	f := scriptFields{script: "test-state", v: res.Value}
	out := TestResult{
		InDesiredState:             f.boolean("InDesiredState"),
		ResourcesInDesiredState:    f.objects("ResourcesInDesiredState"),
		ResourcesNotInDesiredState: f.objects("ResourcesNotInDesiredState"),
	}
	return out, f.err
}

// Report runs report.ps1. A non-zero exit code means that the status cannot be
// read and is an error; an empty history is a valid answer with an empty Status.
func (s *scriptAdapter) Report(ctx context.Context) (RunStatus, error) {
	res, err := s.r.Run(ctx, psrun.Script{Name: "report", Args: []string{"-Json"}})
	if err != nil {
		return RunStatus{}, err
	}
	if res.ExitCode != 0 {
		return RunStatus{}, scriptFailure("report", res)
	}
	f := scriptFields{script: "report", v: res.Value}
	out := RunStatus{
		JobId:           f.str("JobId"),
		Status:          f.str("Status"),
		RebootRequested: f.boolean("RebootRequested"),
		Errors:          f.strings("Errors"),
		StatusData:      f.strings("StatusData"),
	}
	return out, f.err
}

// scriptFailure is the error of a script that exited with a non-zero code. Its
// stderr is untrusted text and is escaped.
func scriptFailure(name string, res psrun.Result) error {
	return fmt.Errorf("script %s exited with code %d: %s", name, res.ExitCode, logx.Escape(string(res.Stderr)))
}

// scriptFields reads typed fields from the JSON object of a script. A missing
// field or one of another type is an error (the first one is kept in err): it is
// never dropped, because a silently empty field looks like a healthy answer.
type scriptFields struct {
	script string
	v      map[string]any
	err    error
}

func (f *scriptFields) fail(key, want string) {
	if f.err == nil {
		f.err = fmt.Errorf("script %s: field %q is missing or is not %s", f.script, key, want)
	}
}

func (f *scriptFields) str(key string) string {
	s, ok := f.v[key].(string)
	if !ok {
		f.fail(key, "a string")
	}
	return s
}

func (f *scriptFields) boolean(key string) bool {
	b, ok := f.v[key].(bool)
	if !ok {
		f.fail(key, "a Boolean")
	}
	return b
}

func (f *scriptFields) strings(key string) []string {
	list, ok := f.v[key].([]any)
	if !ok {
		f.fail(key, "an array of strings")
		return nil
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		s, ok := item.(string)
		if !ok {
			f.fail(key, "an array of strings")
			return nil
		}
		out = append(out, s)
	}
	return out
}

func (f *scriptFields) objects(key string) []Resource {
	list, ok := f.v[key].([]any)
	if !ok {
		f.fail(key, "an array of objects")
		return nil
	}
	out := make([]Resource, 0, len(list))
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			f.fail(key, "an array of objects")
			return nil
		}
		out = append(out, m)
	}
	return out
}
