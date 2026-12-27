//go:build !windows

package procmon

import "errors"

type TerminateResult struct {
	PID         uint32 `json:"pid"`
	Name        string `json:"name"`
	AgentFamily string `json:"agent_family"`
	ExePath     string `json:"exe_path,omitempty"`
}

func (m *Monitor) SetArmed(_ bool) {}
func (m *Monitor) IsArmed() bool    { return false }

func (m *Monitor) TerminateTrackedProcess(_ uint32, _ string) (TerminateResult, error) {
	return TerminateResult{}, errors.New("process termination is only supported on Windows")
}
