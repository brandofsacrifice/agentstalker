//go:build windows

package procmon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// TerminateResult summarizes a verified, zero-trust process termination.
type TerminateResult struct {
	PID         uint32 `json:"pid"`
	Name        string `json:"name"`
	AgentFamily string `json:"agent_family"`
	ExePath     string `json:"exe_path,omitempty"`
}

// SetArmed toggles session-only process control arming (defaults false on every launch).
func (m *Monitor) SetArmed(armed bool) {
	m.mu.Lock()
	m.armed = armed
	m.mu.Unlock()
}

// IsArmed reports whether session-only process termination controls are currently armed.
func (m *Monitor) IsArmed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.armed
}

// TerminateTrackedProcess enforces a 5-layer zero-trust termination gate:
//  1. Session-only arming must be enabled (defaults locked/read-only on launch).
//  2. Self-protection rejects PID 0, AgentStalker itself, and its child processes.
//  3. Strict allow-list: PID must exist in the latest tracked local agent/child snapshot.
//  4. TOCTOU name verification: re-queries the live image path before calling TerminateProcess
//     with unprivileged same-user rights ONLY (zero Admin / zero UAC / zero shell).
//  5. Caller emits an in-session SYSTEM audit event for both successes and refusals.
func (m *Monitor) TerminateTrackedProcess(pid uint32, expectedName string) (TerminateResult, error) {
	m.mu.Lock()
	armed := m.armed
	tracked, ok := m.latestProcs[pid]
	m.mu.Unlock()

	// Layer 1: Session-only arming
	if !armed {
		return TerminateResult{}, errors.New("process controls are locked (read-only mode); arm controls first")
	}

	// Layer 2: Self-protection
	selfPID := uint32(os.Getpid())
	if pid == 0 || pid == selfPID {
		return TerminateResult{}, errors.New("refused: cannot terminate AgentStalker or system idle process")
	}

	// Layer 3: Strict tracked agent allow-list
	if !ok || !tracked.CanTerminate {
		return TerminateResult{}, fmt.Errorf("refused: PID %d is not a tracked user-owned agent process", pid)
	}
	if expectedName != "" && !strings.EqualFold(tracked.Name, expectedName) {
		return TerminateResult{}, fmt.Errorf("refused: PID %d name mismatch (expected %q, tracked %q)", pid, expectedName, tracked.Name)
	}

	// Layer 4: Unprivileged open + live image path TOCTOU check
	const access = windows.PROCESS_QUERY_LIMITED_INFORMATION | windows.PROCESS_TERMINATE
	h, err := windows.OpenProcess(access, false, pid)
	if err != nil {
		return TerminateResult{}, fmt.Errorf("cannot open PID %d (same-user unprivileged rights only): %w", pid, err)
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if qErr := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); qErr != nil {
		return TerminateResult{}, fmt.Errorf("refused: cannot verify live executable image for PID %d: %w", pid, qErr)
	}
	livePath := windows.UTF16ToString(buf[:size])
	liveBase := filepath.Base(livePath)
	if !strings.EqualFold(liveBase, tracked.Name) {
		return TerminateResult{}, fmt.Errorf("refused: PID %d recycled (live image %q != tracked %q)", pid, liveBase, tracked.Name)
	}

	if err := windows.TerminateProcess(h, 1); err != nil {
		return TerminateResult{}, fmt.Errorf("TerminateProcess failed for PID %d: %w", pid, err)
	}
	return TerminateResult{
		PID:         pid,
		Name:        tracked.Name,
		AgentFamily: tracked.AgentFamily,
		ExePath:     livePath,
	}, nil
}
