//go:build windows

package procmon

import (
	"os"
	"strings"
	"testing"

	"github.com/brandofsacrifice/agentstalker/internal/model"
)

func TestTerminateGateSafetyLayers(t *testing.T) {
	m := New(nil, nil)

	// Layer 1: Must refuse when locked (default state on startup).
	if m.IsArmed() {
		t.Fatal("expected monitor to start disarmed (read-only)")
	}
	if _, err := m.TerminateTrackedProcess(12345, "test.exe"); err == nil || !strings.Contains(err.Error(), "locked") {
		t.Fatalf("expected locked refusal, got: %v", err)
	}

	// Arm controls for subsequent layer checks.
	m.SetArmed(true)

	// Layer 2: Self-protection refuses AgentStalker PID & PID 0.
	if _, err := m.TerminateTrackedProcess(uint32(os.Getpid()), "agentstalker.exe"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("expected self-PID refusal, got: %v", err)
	}
	if _, err := m.TerminateTrackedProcess(0, "System"); err == nil {
		t.Fatal("expected PID 0 refusal")
	}

	// Layer 3: Untracked OS PID must be refused.
	if _, err := m.TerminateTrackedProcess(999999, "explorer.exe"); err == nil || !strings.Contains(err.Error(), "not a tracked") {
		t.Fatalf("expected untracked PID refusal, got: %v", err)
	}

	// Name mismatch must be refused before opening handle.
	m.mu.Lock()
	m.latestProcs[424242] = model.ProcessInfo{PID: 424242, Name: "python.exe", CanTerminate: true}
	m.mu.Unlock()
	if _, err := m.TerminateTrackedProcess(424242, "cmd.exe"); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected name mismatch refusal, got: %v", err)
	}
}
