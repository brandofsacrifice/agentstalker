package adapters

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/brandofsacrifice/agentstalker/internal/model"
	"github.com/brandofsacrifice/agentstalker/internal/store"
)

func TestAntigravityTranscriptParsingAndRedaction(t *testing.T) {
	dir := t.TempDir()
	convID := "11111111-2222-3333-4444-555555555555"
	logDir := filepath.Join(dir, ".gemini", "antigravity", "brain", convID, ".system_generated", "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fixture := `{"step_index":1,"type":"PLANNER_RESPONSE","created_at":"2026-12-27T12:00:00Z","model":"test-model","input_tokens":100,"output_tokens":50,"thinking":"Inspecting the local log file","tool_calls":[{"name":"run_command","args":{"CommandLine":"echo sk-proj-Q7mK9xR2vL4nP8wT1yC6jH3fB5dS0aZ2","toolSummary":"Echo test"}}]}
{"step_index":2,"type":"GENERIC","created_at":"2026-12-27T12:00:01Z","exit_code":1,"content":"command failed with error"}
`
	if err := os.WriteFile(filepath.Join(logDir, "transcript.jsonl"), []byte(fixture), 0o644); err != nil {
		t.Fatal(err)
	}

	st := store.New(100, "0.1.0")
	defer st.Close()
	mgr := NewManager(st, nil)
	ad := NewAntigravityAdapter(dir, mgr.Ingest, st.UpsertSession, st.SetSource)
	ad.ScanOnce()

	evs := st.QueryEvents(model.EventFilter{Limit: 10}, false)
	if len(evs) != 3 {
		t.Fatalf("expected 3 events (THINKING, EXEC, LOG), got %d", len(evs))
	}
	posture := st.Posture()
	if posture.SecretsRedactedTotal < 1 {
		t.Fatalf("expected secret in CommandLine to be redacted, got %d", posture.SecretsRedactedTotal)
	}
	if posture.AlertsBySeverity["warn"] < 1 {
		t.Fatalf("expected warn alert for exit_code=1, got %+v", posture.AlertsBySeverity)
	}
}
