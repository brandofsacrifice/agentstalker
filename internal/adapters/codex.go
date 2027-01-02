package adapters

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/brandofsacrifice/nulliris/internal/model"
	"github.com/brandofsacrifice/nulliris/internal/security"
)

// CodexAdapter watches %USERPROFILE%\.codex strictly read-only.
type CodexAdapter struct {
	rootDir string
	idxPath string
	sessDir string
	emit    EmitFunc
	upsert  UpsertSessionFunc
	status  StatusFunc

	mu       sync.Mutex
	offsets  map[string]int64
	lineNums map[string]int
	names    map[string]string
	bytes    int64
	events   int64
}

func NewCodexAdapter(home string, emit EmitFunc, upsert UpsertSessionFunc, status StatusFunc) *CodexAdapter {
	root := filepath.Join(home, ".codex")
	return &CodexAdapter{
		rootDir:  root,
		idxPath:  filepath.Join(root, "session_index.jsonl"),
		sessDir:  filepath.Join(root, "sessions"),
		emit:     emit,
		upsert:   upsert,
		status:   status,
		offsets:  make(map[string]int64),
		lineNums: make(map[string]int),
		names:    make(map[string]string),
	}
}

func (c *CodexAdapter) ID() string   { return "builtin-codex" }
func (c *CodexAdapter) Name() string { return "Codex CLI / Desktop" }
func (c *CodexAdapter) Path() string { return c.rootDir }

func (c *CodexAdapter) Run(ctx context.Context) {
	c.ScanOnce()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			c.readIndex()
			c.scanSessions(false)
			c.reportStatus()
		}
	}
}

func (c *CodexAdapter) ScanOnce() {
	c.readIndex()
	c.scanSessions(true)
	c.reportStatus()
}

func (c *CodexAdapter) readIndex() {
	lines, _, _, err := security.ReadLinesFrom(c.idxPath, 0, 128*1024)
	if err != nil {
		return
	}
	for _, line := range lines {
		var rec struct {
			ID         string `json:"id"`
			ThreadName string `json:"thread_name"`
			UpdatedAt  string `json:"updated_at"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil || rec.ID == "" {
			continue
		}
		c.mu.Lock()
		c.names[rec.ID] = rec.ThreadName
		c.mu.Unlock()
		c.upsert(model.AgentSession{
			ID:           rec.ID,
			AgentType:    "codex",
			Title:        rec.ThreadName,
			LastActivity: normalizeTS(rec.UpdatedAt),
		})
	}
}

func (c *CodexAdapter) scanSessions(initial bool) {
	type cand struct {
		path string
		mod  time.Time
	}
	var cands []cand
	_ = filepath.WalkDir(c.sessDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if strings.HasPrefix(d.Name(), "rollout-") && strings.HasSuffix(d.Name(), ".jsonl") {
			if info, err := d.Info(); err == nil {
				cands = append(cands, cand{path: path, mod: info.ModTime()})
			}
		}
		return nil
	})
	sort.Slice(cands, func(i, j int) bool { return cands[i].mod.After(cands[j].mod) })
	if len(cands) > 15 {
		cands = cands[:15]
	}

	for _, f := range cands {
		sessID := extractCodexID(f.path)
		c.mu.Lock()
		off := c.offsets[f.path]
		lastLine := c.lineNums[f.path]
		title := c.names[sessID]
		c.mu.Unlock()

		tail := firstReadTail(initial, off)
		lines, newOff, newLastLine, _, err := security.ReadNumberedLinesFrom(f.path, off, lastLine, tail)
		if err != nil || (newOff == off && len(lines) == 0) {
			continue
		}
		delta := newOff - off
		if delta < 0 {
			delta = newOff
		}
		c.mu.Lock()
		c.offsets[f.path] = newOff
		c.lineNums[f.path] = newLastLine
		c.bytes += delta
		c.mu.Unlock()

		for _, nl := range lines {
			c.parseLine(sessID, title, f.path, nl.Line, nl.Text)
		}
	}
}

func (c *CodexAdapter) parseLine(sessID, title, path string, sourceLine int, raw string) {
	var rec struct {
		Timestamp string          `json:"timestamp"`
		Ordinal   int             `json:"ordinal"`
		Type      string          `json:"type"`
		Payload   json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		if len(raw) >= security.MaxLineBytes {
			c.emit(oversizedLineEvent("codex", sessID, "", path, sourceLine, raw))
		}
		return
	}
	if title == "" {
		if len(sessID) > 8 {
			title = "Codex " + sessID[:8]
		} else {
			title = "Codex Session"
		}
	}
	ts := normalizeTS(rec.Timestamp)

	var p map[string]any
	if err := json.Unmarshal(rec.Payload, &p); err != nil {
		return
	}
	ptype, _ := p["type"].(string)

	emitOne := func(ev model.Event) {
		ev.Timestamp = ts
		ev.AgentType = "codex"
		ev.SessionID = sessID
		ev.SessionTitle = title
		ev.StepIndex = rec.Ordinal
		ev.SourcePath = path
		ev.SourceLine = sourceLine
		c.emit(ev)
		c.mu.Lock()
		c.events++
		c.mu.Unlock()
	}

	switch rec.Type {
	case "response_item":
		switch ptype {
		case "reasoning":
			txt := extractCodexText(p["summary"])
			if txt == "" {
				txt = extractCodexText(p["content"])
			}
			if txt != "" {
				emitOne(model.Event{
					Kind:  model.KindThinking,
					Title: "Reasoning: " + clipLine(txt, 92),
					Body:  txt,
				})
			}
		case "custom_tool_call", "function_call":
			name, _ := p["name"].(string)
			args := ""
			if inp, ok := p["input"].(string); ok {
				args = inp
			} else if inp, ok := p["arguments"].(string); ok {
				args = inp
			}
			kind := model.KindAction
			if strings.Contains(strings.ToLower(name), "shell") || strings.Contains(strings.ToLower(name), "exec") {
				kind = model.KindExec
			}
			cmd := codexCommand(args)
			emitOne(model.Event{
				Kind:     kind,
				ToolName: name,
				Title:    name + "  " + clipLine(cmd, 76),
				Command:  cmd,
				ArgsJSON: args,
			})
		case "custom_tool_call_output", "function_call_output":
			out := extractCodexText(p["output"])
			if out != "" {
				emitOne(model.Event{
					Kind:  model.KindLog,
					Title: clipLine(out, 96),
					Body:  out,
				})
			}
		case "message":
			role, _ := p["role"].(string)
			txt := extractCodexText(p["content"])
			if txt != "" {
				kind := model.KindResponse
				if role == "user" {
					kind = model.KindSystem
				}
				emitOne(model.Event{
					Kind:  kind,
					Title: clipLine(txt, 96),
					Body:  txt,
				})
			}
		}
	case "event_msg":
		if ptype == "token_count" {
			if info, ok := p["info"].(map[string]any); ok {
				if usage, ok := info["last_token_usage"].(map[string]any); ok {
					inTok := int64FromAny(usage["input_tokens"])
					cacheTok := int64FromAny(usage["cached_input_tokens"])
					outTok := int64FromAny(usage["output_tokens"])
					// OpenAI counts cached tokens inside input_tokens; the rest of NullIris treats them as separate.
					if cacheTok <= inTok {
						inTok -= cacheTok
					}
					if inTok > 0 || outTok > 0 || cacheTok > 0 {
						emitOne(model.Event{
							Kind:            model.KindSystem,
							Title:           "Token usage checkpoint",
							InputTokens:     inTok,
							CacheReadTokens: cacheTok,
							OutputTokens:    outTok,
						})
					}
				}
			}
		}
	}
}

func (c *CodexAdapter) reportStatus() {
	c.mu.Lock()
	files := len(c.offsets)
	bytes := c.bytes
	events := c.events
	c.mu.Unlock()
	st := "missing"
	if _, err := os.Stat(c.rootDir); err == nil {
		if files > 0 {
			st = "watching"
		} else {
			st = "idle"
		}
	}
	c.status(model.SourceStatus{
		ID:            c.ID(),
		Name:          c.Name(),
		AgentType:     "codex",
		Path:          c.rootDir,
		Enabled:       true,
		Status:        st,
		FilesTracked:  files,
		BytesRead:     bytes,
		EventsEmitted: events,
		Custom:        false,
	})
}

// codexCommand unwraps the command line from shell-style JSON arguments such as
// {"command":["bash","-lc","ls"]} or {"cmd":"ls"}; anything else is returned unchanged.
func codexCommand(args string) string {
	var m map[string]any
	if err := json.Unmarshal([]byte(args), &m); err != nil {
		return args
	}
	for _, key := range []string{"command", "cmd"} {
		switch v := m[key].(type) {
		case string:
			if v != "" {
				return v
			}
		case []any:
			parts := make([]string, 0, len(v))
			for _, p := range v {
				if s, ok := p.(string); ok {
					parts = append(parts, s)
				}
			}
			if len(parts) > 0 {
				return strings.Join(parts, " ")
			}
		}
	}
	return args
}

func extractCodexID(path string) string {
	base := strings.TrimSuffix(filepath.Base(path), ".jsonl")
	// rollout-2026-09-10T19-26-03-<uuid>
	if len(base) >= 36 {
		return base[len(base)-36:]
	}
	return base
}

func extractCodexText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var parts []string
		for _, item := range t {
			if m, ok := item.(map[string]any); ok {
				if s, ok := m["text"].(string); ok && s != "" {
					parts = append(parts, s)
				}
			} else if s, ok := item.(string); ok && s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		if s, ok := t["text"].(string); ok {
			return s
		}
		b, _ := json.Marshal(t)
		return string(b)
	}
	return ""
}

func int64FromAny(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	}
	return 0
}
