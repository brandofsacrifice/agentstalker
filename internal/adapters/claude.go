package adapters

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/brandofsacrifice/nulliris/internal/model"
	"github.com/brandofsacrifice/nulliris/internal/security"
)

var claudeExitRe = regexp.MustCompile(`^Exit code (\d{1,10})\b`)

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
	titles   map[string]string
	usageIDs map[string]string // session -> last message ID whose usage was counted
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
		titles:   make(map[string]string),
		usageIDs: make(map[string]string),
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
		sessID := strings.TrimSuffix(filepath.Base(f.path), ".jsonl")
		ws, parentID := claudeLineage(f.path)
		if parentID != "" {
			c.upsert(model.AgentSession{ID: sessID, ParentID: parentID, NestingDepth: 1, AgentType: "claude", Workspace: ws})
		}
		for _, nl := range lines {
			c.parseLine(sessID, ws, f.path, nl.Line, nl.Text)
		}
	}
}

// claudeLineage returns the project folder and, for <project>/<session>/subagents/agent-*.jsonl
// transcripts, the ID of the session that spawned the subagent.
func claudeLineage(path string) (workspace, parentID string) {
	dir := filepath.Dir(path)
	if filepath.Base(dir) == "subagents" {
		sess := filepath.Dir(dir)
		return filepath.Base(filepath.Dir(sess)), filepath.Base(sess)
	}
	return filepath.Base(dir), ""
}

func (c *ClaudeAdapter) parseLine(sessID, ws, path string, sourceLine int, raw string) {
	var rec struct {
		Timestamp string `json:"timestamp"`
		Type      string `json:"type"`
		Title     string `json:"customTitle"`
		Message   struct {
			ID      string          `json:"id"`
			Model   string          `json:"model"`
			Content json.RawMessage `json:"content"`
			Usage   struct {
				InputTokens     int64 `json:"input_tokens"`
				CacheWrite      int64 `json:"cache_creation_input_tokens"`
				CacheReadTokens int64 `json:"cache_read_input_tokens"`
				OutputTokens    int64 `json:"output_tokens"`
			} `json:"usage"`
		} `json:"message"`
	}
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		if len(raw) >= security.MaxLineBytes {
			c.emit(oversizedLineEvent("claude", sessID, ws, path, sourceLine, raw))
		}
		return
	}
	switch rec.Type {
	case "user", "assistant":
	case "custom-title":
		if rec.Title != "" {
			c.mu.Lock()
			c.titles[sessID] = rec.Title
			c.mu.Unlock()
			c.upsert(model.AgentSession{ID: sessID, AgentType: "claude", Title: rec.Title, Workspace: ws})
		}
		return
	default:
		// Bookkeeping records (e.g. api-request-blob) replay messages already logged elsewhere.
		return
	}
	ts := normalizeTS(rec.Timestamp)
	title := "Claude " + sessID
	if len(sessID) > 8 {
		title = "Claude " + sessID[:8]
	}

	usage := rec.Message.Usage
	c.mu.Lock()
	// Claude Code writes one line per content block and repeats the message's full usage on each.
	// Blocks of one message are one step, and its usage counts once.
	usageAttached := rec.Message.ID != "" && c.usageIDs[sessID] == rec.Message.ID
	if !usageAttached {
		c.stepIdx[sessID]++
	}
	step := c.stepIdx[sessID]
	if t := c.titles[sessID]; t != "" {
		title = t
	}
	c.mu.Unlock()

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
		if !usageAttached && (usage.InputTokens+usage.CacheWrite > 0 || usage.OutputTokens > 0 || usage.CacheReadTokens > 0) {
			ev.InputTokens = usage.InputTokens + usage.CacheWrite
			ev.CacheReadTokens = usage.CacheReadTokens
			ev.OutputTokens = usage.OutputTokens
			usageAttached = true
			c.mu.Lock()
			c.usageIDs[sessID] = rec.Message.ID
			c.mu.Unlock()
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
		IsError  bool            `json:"is_error"`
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
				ev := model.Event{
					Kind:  model.KindLog,
					Title: clipLine(txt, 96),
					Body:  txt,
				}
				if m := claudeExitRe.FindStringSubmatch(txt); blk.IsError && m != nil {
					if code, err := strconv.Atoi(m[1]); err == nil {
						ev.ExitCode = &code
					}
				}
				emitOne(ev)
			}
		case "text":
			if blk.Text != "" && rec.Type == "user" {
				emitOne(model.Event{
					Kind:  model.KindSystem,
					Title: "User prompt: " + clipLine(blk.Text, 92),
					Body:  blk.Text,
				})
			} else if blk.Text != "" {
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
