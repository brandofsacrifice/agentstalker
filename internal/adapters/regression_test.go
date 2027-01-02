package adapters

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/brandofsacrifice/nulliris/internal/model"
	"github.com/brandofsacrifice/nulliris/internal/security"
	"github.com/brandofsacrifice/nulliris/internal/store"
)

func newTestStore(t *testing.T) (*store.Store, *Manager) {
	t.Helper()
	st := store.New(100, "test")
	t.Cleanup(st.Close)
	return st, NewManager(st, nil)
}

func TestClaudeUsageCountedOncePerMessage(t *testing.T) {
	st, mgr := newTestStore(t)
	cl := NewClaudeAdapter(t.TempDir(), mgr.Ingest, st.UpsertSession, st.SetSource)
	const usage = `"usage":{"input_tokens":10,"cache_creation_input_tokens":90,"cache_read_input_tokens":900,"output_tokens":50}`
	feed := func(n int, s string) { cl.parseLine("s1", "proj", "c.jsonl", n, s) }
	feed(1, `{"type":"assistant","message":{"id":"m1",`+usage+`,"content":[{"type":"text","text":"hi"}]}}`)
	feed(2, `{"type":"assistant","message":{"id":"m1",`+usage+`,"content":[{"type":"tool_use","name":"Read","input":{"file_path":"/a/main.go"}}]}}`)
	feed(3, `{"type":"assistant","message":{"id":"m2",`+usage+`,"content":[{"type":"text","text":"done"}]}}`)
	feed(4, `{"type":"api-request-blob","message":{"role":"user","content":[{"type":"text","text":"replayed"}]}}`)
	feed(5, `{"type":"user","message":{"content":[{"type":"tool_result","is_error":true,"content":"Exit code 2\nboom"}]}}`)
	feed(6, `{"type":"custom-title","customTitle":"Fix the parser"}`)

	s := st.Sessions()[0]
	if s.InputTokens != 200 || s.CacheReadTokens != 1800 || s.OutputTokens != 100 {
		t.Fatalf("usage not counted once per message: %+v", s)
	}
	if s.Title != "Fix the parser" {
		t.Fatalf("custom title ignored: %q", s.Title)
	}
	evs := st.QueryEvents(model.EventFilter{Limit: 10}, false)
	if len(evs) != 4 {
		t.Fatalf("expected 4 events (replayed blob skipped), got %d", len(evs))
	}
	if evs[0].ExitCode == nil || *evs[0].ExitCode != 2 {
		t.Fatalf("exit code not parsed: %+v", evs[0])
	}
	if !strings.Contains(evs[2].Title, "main.go") {
		t.Fatalf("tool title lacks its file: %q", evs[2].Title)
	}
}

func TestClaudeSubagentLineage(t *testing.T) {
	ws, parent := claudeLineage(filepath.Join("projects", "proj", "sess-1", "subagents", "agent-9.jsonl"))
	if ws != "proj" || parent != "sess-1" {
		t.Fatalf("got %q %q", ws, parent)
	}
	if ws, parent = claudeLineage(filepath.Join("projects", "proj", "sess-1.jsonl")); ws != "proj" || parent != "" {
		t.Fatalf("got %q %q", ws, parent)
	}
}

func TestOversizedRecordIsVisible(t *testing.T) {
	st, mgr := newTestStore(t)
	cl := NewClaudeAdapter(t.TempDir(), mgr.Ingest, st.UpsertSession, st.SetSource)
	cl.parseLine("s1", "proj", "c.jsonl", 7, `{"type":"assistant","x":"`+strings.Repeat("a", security.MaxLineBytes))
	evs := st.QueryEvents(model.EventFilter{Limit: 5}, false)
	if len(evs) != 1 || evs[0].SourceLine != 7 {
		t.Fatalf("truncated record vanished silently: %+v", evs)
	}
}

func TestCodexCommandAndCachedTokens(t *testing.T) {
	for in, want := range map[string]string{
		`{"command":["bash","-lc","ls -la"]}`: "bash -lc ls -la",
		`{"cmd":"git status"}`:                "git status",
		`await tools.exec("ls")`:              `await tools.exec("ls")`,
	} {
		if got := codexCommand(in); got != want {
			t.Errorf("codexCommand(%s) = %q, want %q", in, got, want)
		}
	}
	st, mgr := newTestStore(t)
	cx := NewCodexAdapter(t.TempDir(), mgr.Ingest, st.UpsertSession, st.SetSource)
	cx.parseLine("s1", "t", "r.jsonl", 1, `{"type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":1000,"cached_input_tokens":900,"output_tokens":5}}}}`)
	if s := st.Sessions()[0]; s.InputTokens != 100 || s.CacheReadTokens != 900 {
		t.Fatalf("cached tokens double-counted: %+v", s)
	}
}

func TestSecretNotDowngradedByMentioningTestFile(t *testing.T) {
	const key = "sk-proj-Z9xK7mP2qR4vT8nL1wY6cH3jF5bD0sA2eG7u"
	for path, want := range map[string]int64{"config.yaml": 1, "redact_test.go": 0, `\"C:\\\\dev\\\\redact_test.go\"`: 0} {
		st, mgr := newTestStore(t)
		mgr.Ingest(model.Event{Kind: model.KindAction, ToolName: "Write", SessionID: "s",
			ArgsJSON: `{"file_path":"` + path + `","content":"see foo_test.go ` + key + `"}`})
		if got := st.Posture().SecretsRedactedTotal; got != want {
			t.Errorf("%s: got %d secret hits, want %d", path, got, want)
		}
	}
}
