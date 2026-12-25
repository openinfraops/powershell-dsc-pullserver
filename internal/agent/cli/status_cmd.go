package cli

import (
	"fmt"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// runStatus prints the agent state read from the state file.
func (a *App) runStatus(args []string) int {
	st, err := a.stateStore().Load()
	if err != nil {
		a.errorf("status: %v", err)
		return 1
	}
	fmt.Fprintf(a.Stdout, "enrollment: %s\n", st.Enrolment)
	fmt.Fprintf(a.Stdout, "enrolled: %v\n", st.Enrolled)
	if st.AgentID != "" {
		fmt.Fprintf(a.Stdout, "agent_id: %s\n", st.AgentID)
	}
	switch st.LCMStatus {
	case "":
	case state.LCMNeutral:
		fmt.Fprintln(a.Stdout, "lcm: neutral")
	default:
		fmt.Fprintf(a.Stdout, "lcm: %s - the agent does nothing; %s\n", st.LCMStatus, neutraliseHint)
	}
	for _, name := range st.ConfigNames {
		fmt.Fprintf(a.Stdout, "config: %s -> %s\n", name, checksumOrEmpty(st.Configs[name].Checksum))
	}
	if st.ConfigHash != "" {
		fmt.Fprintf(a.Stdout, "config_hash: %s\n", st.ConfigHash)
	}
	fmt.Fprintf(a.Stdout, "last_run: %s\n", formatLastRun(st.LastRun))
	if a.LogProblem != "" {
		fmt.Fprintf(a.Stdout, "log_warning: %s\n", a.LogProblem)
	}
	return 0
}

func checksumOrEmpty(s string) string {
	if s == "" {
		return "(not applied)"
	}
	return s
}

func formatLastRun(r state.RunInfo) string {
	if r.Start.IsZero() && r.End.IsZero() {
		return "none"
	}
	result := r.Result
	if result == "" {
		result = "unknown"
	}
	return fmt.Sprintf("%s %s -> %s (%s)", r.Type, r.Start.UTC().Format(time.RFC3339), result, r.End.UTC().Format(time.RFC3339))
}
