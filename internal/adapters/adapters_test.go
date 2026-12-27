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

func TestClaudeAdapterPromptUsageAndStepIndex(t *testing.T) {
	st := store.New(100, "0.13.0")
	defer st.Close()
	mgr := NewManager(st, nil)
	cl := NewClaudeAdapter(t.TempDir(), mgr.Ingest, st.UpsertSession, st.SetSource)

	// 1. Plain-string user prompt
	cl.parseLine("sess-1234", "proj", "c.jsonl", 1, `{"timestamp":"2026-12-27T12:00:00Z","type":"user","message":{"content":"Audit this module"}}`)
	// 2. Thinking + tool_use share StepIndex and usage attaches once on first emitted block
	cl.parseLine("sess-1234", "proj", "c.jsonl", 2, `{"timestamp":"2026-12-27T12:00:01Z","type":"assistant","message":{"model":"claude-test","usage":{"input_tokens":500,"cache_read_input_tokens":100,"output_tokens":75},"content":[{"type":"thinking","thinking":"Checking command"},{"type":"tool_use","name":"Bash","input":{"command":"echo ok"}}]}}`)
	// 3. Tool-only message (no thinking block) still records usage tokens
	cl.parseLine("sess-1234", "proj", "c.jsonl", 3, `{"timestamp":"2026-12-27T12:00:02Z","type":"assistant","message":{"model":"claude-test","usage":{"input_tokens":200,"output_tokens":40},"content":[{"type":"tool_use","name":"Edit","input":{"file_path":"a.go","old_string":"old","new_string":"new"}}]}}`)

	evs := st.QueryEvents(model.EventFilter{Limit: 10}, false)
	if len(evs) != 4 {
		t.Fatalf("expected 4 events, got %d: %+v", len(evs), evs)
	}

	var sawPrompt bool
	var thinkStep, execStep int
	var totalIn, totalOut int64
	for _, ev := range evs {
		totalIn += ev.InputTokens
		totalOut += ev.OutputTokens
		if ev.Kind == model.KindSystem && ev.Body == "Audit this module" {
			sawPrompt = true
		}
		if ev.Kind == model.KindThinking {
			thinkStep = ev.StepIndex
		}
		if ev.Kind == model.KindExec {
			execStep = ev.StepIndex
		}
	}
	if !sawPrompt {
		t.Fatalf("expected plain-string user prompt event")
	}
	if thinkStep == 0 || thinkStep != execStep {
		t.Fatalf("expected thinking and tool_use to share non-zero StepIndex, got think=%d exec=%d", thinkStep, execStep)
	}
	if totalIn != 700 || totalOut != 115 {
		t.Fatalf("expected usage tokens summed once per message (in=700 out=115), got in=%d out=%d", totalIn, totalOut)
	}
}
