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

	"github.com/brandofsacrifice/agentstalker/internal/model"
	"github.com/brandofsacrifice/agentstalker/internal/security"
)

// ClaudeAdapter auto-detects and tails %USERPROFILE%\.claude\projects\**\*.jsonl.
type ClaudeAdapter struct {
	rootDir string
	projDir string
	emit    EmitFunc
	upsert  UpsertSessionFunc
	status  StatusFunc

	mu       sync.Mutex
	offsets  map[string]int64
	lineNums map[string]int
	stepIdx  map[string]int
	bytes    int64
	events   int64
}

func NewClaudeAdapter(home string, emit EmitFunc, upsert UpsertSessionFunc, status StatusFunc) *ClaudeAdapter {
	root := filepath.Join(home, ".claude")
	return &ClaudeAdapter{
		rootDir:  root,
		projDir:  filepath.Join(root, "projects"),
		emit:     emit,
		upsert:   upsert,
		status:   status,
		offsets:  make(map[string]int64),
		lineNums: make(map[string]int),
		stepIdx:  make(map[string]int),
	}
}

func (c *ClaudeAdapter) ID() string   { return "builtin-claude" }
func (c *ClaudeAdapter) Name() string { return "Claude Code" }
func (c *ClaudeAdapter) Path() string { return c.rootDir }

func (c *ClaudeAdapter) Run(ctx context.Context) {
	c.ScanOnce()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			c.scan(false)
			c.reportStatus()
		}
	}
}

func (c *ClaudeAdapter) ScanOnce() {
	c.scan(true)
	c.reportStatus()
}

func (c *ClaudeAdapter) scan(initial bool) {
	if _, err := os.Stat(c.projDir); err != nil {
		return
	}
	type cand struct {
		path string
		mod  time.Time
	}
	var cands []cand
	_ = filepath.WalkDir(c.projDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if strings.HasSuffix(d.Name(), ".jsonl") {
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
		c.mu.Lock()
		off := c.offsets[f.path]
		lastLine := c.lineNums[f.path]
		c.mu.Unlock()
		tail := int64(0)
		if initial && off == 0 {
			tail = security.InitialTailBytes
		}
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
		sessID := strings.TrimSuffix(filepath.Base(f.path), ".jsonl")
		ws := filepath.Base(filepath.Dir(f.path))
		for _, nl := range lines {
			c.parseLine(sessID, ws, f.path, nl.Line, nl.Text)
		}
	}
}

func (c *ClaudeAdapter) parseLine(sessID, ws, path string, sourceLine int, raw string) {
	var rec struct {
		Timestamp string `json:"timestamp"`
		Type      string `json:"type"`
		Message   struct {
			Model   string          `json:"model"`
			Content json.RawMessage `json:"content"`
			Usage   struct {
				InputTokens     int64 `json:"input_tokens"`
				CacheReadTokens int64 `json:"cache_read_input_tokens"`
				OutputTokens    int64 `json:"output_tokens"`
			} `json:"usage"`
		} `json:"message"`
	}
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return
	}
	ts := normalizeTS(rec.Timestamp)
	title := "Claude " + sessID
	if len(sessID) > 8 {
		title = "Claude " + sessID[:8]
	}

	c.mu.Lock()
	c.stepIdx[sessID]++
	step := c.stepIdx[sessID]
	c.mu.Unlock()

	usageAttached := false
	emitOne := func(ev model.Event) {
		ev.Timestamp = ts
		ev.AgentType = "claude"
		ev.SessionID = sessID
		ev.SessionTitle = title
		ev.Workspace = ws
		ev.StepIndex = step
		ev.Model = rec.Message.Model
		ev.SourcePath = path
		ev.SourceLine = sourceLine
		if !usageAttached && (rec.Message.Usage.InputTokens > 0 || rec.Message.Usage.OutputTokens > 0 || rec.Message.Usage.CacheReadTokens > 0) {
			ev.InputTokens = rec.Message.Usage.InputTokens
			ev.CacheReadTokens = rec.Message.Usage.CacheReadTokens
			ev.OutputTokens = rec.Message.Usage.OutputTokens
			usageAttached = true
		}
		c.emit(ev)
		c.mu.Lock()
		c.events++
		c.mu.Unlock()
	}

	if len(rec.Message.Content) == 0 {
		return
	}

	// Plain-string user prompts (e.g. {"type":"user","message":{"content":"..."}})
	var plain string
	if err := json.Unmarshal(rec.Message.Content, &plain); err == nil {
		if strings.TrimSpace(plain) != "" {
			emitOne(model.Event{
				Kind:  model.KindSystem,
				Title: "User prompt: " + clipLine(plain, 92),
				Body:  plain,
			})
		}
		return
	}

	var blocks []struct {
		Type     string          `json:"type"`
		Text     string          `json:"text"`
		Thinking string          `json:"thinking"`
		Name     string          `json:"name"`
		Input    json.RawMessage `json:"input"`
		Content  json.RawMessage `json:"content"`
	}
	if err := json.Unmarshal(rec.Message.Content, &blocks); err != nil {
		return
	}

	for _, blk := range blocks {
		switch blk.Type {
		case "thinking":
			if blk.Thinking != "" {
				emitOne(model.Event{
					Kind:  model.KindThinking,
					Title: "Thinking: " + clipLine(blk.Thinking, 92),
					Body:  blk.Thinking,
				})
			}
		case "tool_use":
			argsStr := string(blk.Input)
			var m map[string]any
			_ = json.Unmarshal(blk.Input, &m)
			kind := model.KindAction
			cmd := ""
			if strings.EqualFold(blk.Name, "Bash") || strings.EqualFold(blk.Name, "PowerShell") {
				kind = model.KindExec
				if v, ok := m["command"].(string); ok {
					cmd = v
				}
			}
			emitOne(model.Event{
				Kind:     kind,
				ToolName: blk.Name,
				Title:    blk.Name + "  " + clipLine(cmd+summarizeArgs(blk.Name, m), 78),
				Command:  cmd,
				ArgsJSON: argsStr,
			})
		case "tool_result":
			txt := rawMessageToText(blk.Content)
			if txt != "" {
				emitOne(model.Event{
					Kind:  model.KindLog,
					Title: clipLine(txt, 96),
					Body:  txt,
				})
			}
		case "text":
			if blk.Text != "" {
				emitOne(model.Event{
					Kind:  model.KindResponse,
					Title: clipLine(blk.Text, 96),
					Body:  blk.Text,
				})
			}
		}
	}
}

func (c *ClaudeAdapter) reportStatus() {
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
		AgentType:     "claude",
		Path:          c.rootDir,
		Enabled:       true,
		Status:        st,
		FilesTracked:  files,
		BytesRead:     bytes,
		EventsEmitted: events,
		Custom:        false,
	})
}
