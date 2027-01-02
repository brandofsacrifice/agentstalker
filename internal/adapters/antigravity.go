package adapters

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/brandofsacrifice/nulliris/internal/model"
	"github.com/brandofsacrifice/nulliris/internal/security"
	_ "modernc.org/sqlite"
)

// AntigravityAdapter watches %USERPROFILE%\.gemini\antigravity strictly read-only.
type AntigravityAdapter struct {
	rootDir  string
	dbPath   string
	brainDir string
	emit     EmitFunc
	upsert   UpsertSessionFunc
	status   StatusFunc

	mu       sync.Mutex
	offsets  map[string]int64
	lineNums map[string]int
	meta     map[string]agSessionMeta
	bytes    int64
	events   int64
	lastErr  string
}

type agSessionMeta struct {
	id           string
	title        string
	workspace    string
	status       string
	parentID     string
	nestingDepth int
	notFullyIdle bool
	lastMod      string
}

// NewAntigravityAdapter creates an Antigravity local transcript & SQLite metadata adapter.
func NewAntigravityAdapter(home string, emit EmitFunc, upsert UpsertSessionFunc, status StatusFunc) *AntigravityAdapter {
	root := filepath.Join(home, ".gemini", "antigravity")
	return &AntigravityAdapter{
		rootDir:  root,
		dbPath:   filepath.Join(root, "conversation_summaries.db"),
		brainDir: filepath.Join(root, "brain"),
		emit:     emit,
		upsert:   upsert,
		status:   status,
		offsets:  make(map[string]int64),
		lineNums: make(map[string]int),
		meta:     make(map[string]agSessionMeta),
	}
}

func (a *AntigravityAdapter) ID() string   { return "builtin-antigravity" }
func (a *AntigravityAdapter) Name() string { return "Antigravity" }
func (a *AntigravityAdapter) Path() string { return a.rootDir }

func (a *AntigravityAdapter) WatchPaths() []string {
	return []string{a.rootDir, a.brainDir}
}

func (a *AntigravityAdapter) Run(ctx context.Context) {
	a.refreshDB()
	a.scanTranscripts(true)
	a.reportStatus()

	dbTick := time.NewTicker(3 * time.Second)
	fileTick := time.NewTicker(1 * time.Second)
	defer dbTick.Stop()
	defer fileTick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-dbTick.C:
			a.refreshDB()
			a.reportStatus()
		case <-fileTick.C:
			a.scanTranscripts(false)
			a.reportStatus()
		}
	}
}

// ScanOnce runs a single synchronous metadata + transcript pass (used by --self-check).
func (a *AntigravityAdapter) ScanOnce() {
	a.refreshDB()
	a.scanTranscripts(true)
	a.reportStatus()
}

func (a *AntigravityAdapter) refreshDB() {
	if _, err := os.Stat(a.dbPath); err != nil {
		return
	}
	// Strict read-only SQLite URI so we never acquire write locks or alter the DB.
	slash := filepath.ToSlash(a.dbPath)
	escaped := strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23").Replace(strings.TrimPrefix(slash, "/"))
	uri := "file:///" + escaped + "?mode=ro&_pragma=busy_timeout(1500)&_pragma=query_only(ON)"

	db, err := sql.Open("sqlite", uri)
	if err != nil {
		a.mu.Lock()
		a.lastErr = err.Error()
		a.mu.Unlock()
		return
	}
	defer db.Close()

	rows, err := db.Query(`
		SELECT conversation_id, title, workspace_uris, status, parent_conversation_id, nesting_depth, not_fully_idle, last_modified_time
		FROM conversation_summaries
		ORDER BY last_modified_time DESC
		LIMIT 60
	`)
	if err != nil {
		a.mu.Lock()
		a.lastErr = err.Error()
		a.mu.Unlock()
		return
	}
	defer rows.Close()

	a.mu.Lock()
	a.lastErr = ""
	a.mu.Unlock()

	for rows.Next() {
		var (
			id, title, wsURIs, status, parentID, lastMod string
			depth                                        int
			notIdle                                      int
		)
		if err := rows.Scan(&id, &title, &wsURIs, &status, &parentID, &depth, &notIdle, &lastMod); err != nil {
			continue
		}
		ws := cleanWorkspace(wsURIs)
		cleanStatus := "idle"
		if notIdle != 0 || strings.Contains(strings.ToLower(status), "run") {
			cleanStatus = "active"
		}
		if title == "" {
			if len(id) > 8 {
				title = "Session " + id[:8]
			} else {
				title = "Session " + id
			}
		}
		m := agSessionMeta{
			id:           id,
			title:        title,
			workspace:    ws,
			status:       cleanStatus,
			parentID:     parentID,
			nestingDepth: depth,
			notFullyIdle: notIdle != 0,
			lastMod:      lastMod,
		}
		a.mu.Lock()
		a.meta[id] = m
		a.mu.Unlock()

		a.upsert(model.AgentSession{
			ID:           id,
			ParentID:     parentID,
			NestingDepth: depth,
			AgentType:    "antigravity",
			Title:        title,
			Workspace:    ws,
			Status:       cleanStatus,
			LastActivity: normalizeTS(lastMod),
		})
	}
}

func (a *AntigravityAdapter) scanTranscripts(initial bool) {
	entries, err := os.ReadDir(a.brainDir)
	if err != nil {
		return
	}

	type candidate struct {
		convID string
		path   string
		mod    time.Time
	}
	var cands []candidate
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		p := filepath.Join(a.brainDir, e.Name(), ".system_generated", "logs", "transcript.jsonl")
		info, err := os.Stat(p)
		if err != nil || info.IsDir() {
			continue
		}
		cands = append(cands, candidate{convID: e.Name(), path: p, mod: info.ModTime()})
	}
	sort.Slice(cands, func(i, j int) bool {
		return cands[i].mod.After(cands[j].mod)
	})
	if len(cands) > 25 {
		cands = cands[:25]
	}

	for _, c := range cands {
		a.mu.Lock()
		offset := a.offsets[c.path]
		lastLine := a.lineNums[c.path]
		a.mu.Unlock()

		tail := firstReadTail(initial, offset)
		lines, newOff, newLastLine, _, err := security.ReadNumberedLinesFrom(c.path, offset, lastLine, tail)
		if err != nil {
			continue
		}
		if newOff == offset && len(lines) == 0 {
			continue
		}
		deltaBytes := newOff - offset
		if deltaBytes < 0 {
			deltaBytes = newOff
		}

		a.mu.Lock()
		a.offsets[c.path] = newOff
		a.lineNums[c.path] = newLastLine
		a.bytes += deltaBytes
		meta := a.meta[c.convID]
		a.mu.Unlock()

		for _, nl := range lines {
			a.parseLine(c.convID, c.path, nl.Line, meta, nl.Text)
		}
	}
}

type agTranscriptLine struct {
	StepIndex       int              `json:"step_index"`
	Source          string           `json:"source"`
	Type            string           `json:"type"`
	Status          string           `json:"status"`
	ExitCode        *int             `json:"exit_code"`
	CreatedAt       string           `json:"created_at"`
	Model           string           `json:"model"`
	InputTokens     int64            `json:"input_tokens"`
	CacheReadTokens int64            `json:"cache_read_tokens"`
	OutputTokens    int64            `json:"output_tokens"`
	Content         json.RawMessage  `json:"content"`
	Thinking        string           `json:"thinking"`
	ToolCalls       []agToolCallItem `json:"tool_calls"`
}

type agToolCallItem struct {
	Name string          `json:"name"`
	Args json.RawMessage `json:"args"`
}

func (a *AntigravityAdapter) parseLine(convID, path string, sourceLine int, meta agSessionMeta, raw string) {
	var rec agTranscriptLine
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		if len(raw) >= security.MaxLineBytes {
			a.emit(oversizedLineEvent("antigravity", convID, meta.workspace, path, sourceLine, raw))
		}
		return
	}
	ts := normalizeTS(rec.CreatedAt)
	sessTitle := meta.title
	if sessTitle == "" {
		if len(convID) > 8 {
			sessTitle = "Session " + convID[:8]
		} else {
			sessTitle = "Session " + convID
		}
	}

	base := func(kind model.EventKind, title string) model.Event {
		return model.Event{
			Timestamp:       ts,
			AgentType:       "antigravity",
			SessionID:       convID,
			ParentSessionID: meta.parentID,
			SessionTitle:    sessTitle,
			Workspace:       meta.workspace,
			StepIndex:       rec.StepIndex,
			Kind:            kind,
			Title:           title,
			Model:           rec.Model,
			SourcePath:      path,
			SourceLine:      sourceLine,
		}
	}

	emitOne := func(ev model.Event) {
		a.emit(ev)
		a.mu.Lock()
		a.events++
		a.mu.Unlock()
	}

	switch rec.Type {
	case "USER_INPUT":
		text := rawMessageToText(rec.Content)
		if text == "" {
			return
		}
		ev := base(model.KindSystem, "User prompt: "+clipLine(text, 96))
		ev.Body = text
		emitOne(ev)

	case "PLANNER_RESPONSE":
		tokensAssigned := false
		attachTokens := func(ev *model.Event) {
			if !tokensAssigned {
				ev.InputTokens = rec.InputTokens
				ev.CacheReadTokens = rec.CacheReadTokens
				ev.OutputTokens = rec.OutputTokens
				tokensAssigned = true
			}
		}

		if strings.TrimSpace(rec.Thinking) != "" {
			ev := base(model.KindThinking, "Thinking: "+clipLine(rec.Thinking, 96))
			ev.Body = rec.Thinking
			attachTokens(&ev)
			emitOne(ev)
		}

		for _, tc := range rec.ToolCalls {
			argsStr := string(tc.Args)
			var argsMap map[string]any
			_ = json.Unmarshal(tc.Args, &argsMap)

			kind := model.KindAction
			title := tc.Name
			cmd := ""
			if tc.Name == "run_command" {
				kind = model.KindExec
				if v, ok := argsMap["CommandLine"].(string); ok {
					cmd = v
				}
				if sum, ok := argsMap["toolSummary"].(string); ok && sum != "" {
					title = sum
				} else if cmd != "" {
					title = clipLine(cmd, 96)
				}
			} else if target := summarizeArgs(tc.Name, argsMap); target != "" {
				title = tc.Name + "  " + target
			}

			ev := base(kind, clipLine(title, 110))
			ev.ToolName = tc.Name
			ev.Command = cmd
			ev.ArgsJSON = argsStr
			attachTokens(&ev)
			emitOne(ev)
		}

		if content := rawMessageToText(rec.Content); strings.TrimSpace(content) != "" {
			ev := base(model.KindResponse, clipLine(content, 100))
			ev.Body = content
			attachTokens(&ev)
			emitOne(ev)
		}

	case "GENERIC":
		body := rawMessageToText(rec.Content)
		if body == "" && rec.ExitCode == nil {
			return
		}
		title := "Tool output"
		if rec.ExitCode != nil {
			title = "Exit " + intToStr(*rec.ExitCode) + ": " + clipLine(body, 86)
		} else if body != "" {
			title = clipLine(body, 96)
		}
		ev := base(model.KindLog, title)
		ev.Body = body
		ev.ExitCode = rec.ExitCode
		emitOne(ev)

	case "ERROR_MESSAGE":
		body := rawMessageToText(rec.Content)
		ev := base(model.KindAlert, "Error: "+clipLine(body, 92))
		ev.Body = body
		ev.RiskLevel = model.RiskHigh
		emitOne(ev)
	}
}

func (a *AntigravityAdapter) reportStatus() {
	a.mu.Lock()
	files := len(a.offsets)
	bytes := a.bytes
	events := a.events
	lastErr := a.lastErr
	a.mu.Unlock()

	st := "missing"
	if _, err := os.Stat(a.rootDir); err == nil {
		if files > 0 {
			st = "watching"
		} else {
			st = "idle"
		}
	}
	if lastErr != "" && st == "missing" {
		st = "error"
	}
	a.status(model.SourceStatus{
		ID:            a.ID(),
		Name:          a.Name(),
		AgentType:     "antigravity",
		Path:          a.rootDir,
		Enabled:       true,
		Status:        st,
		FilesTracked:  files,
		BytesRead:     bytes,
		EventsEmitted: events,
		LastError:     lastErr,
		Custom:        false,
	})
}

var rawTimestampRe = regexp.MustCompile(`"(?:timestamp|created_at)":"([^"]{10,40})"`)

// firstReadTail bounds how much history is read the first time a log file is seen.
func firstReadTail(initial bool, offset int64) int64 {
	switch {
	case offset != 0:
		return 0
	case initial:
		return security.InitialTailBytes
	default:
		return security.LateTailBytes
	}
}

// oversizedLineEvent makes a skipped record visible, so an agent cannot hide a tool call from
// the feed just by making it larger than the line cap.
func oversizedLineEvent(agentType, sessID, ws, path string, line int, raw string) model.Event {
	ts := ""
	if m := rawTimestampRe.FindStringSubmatch(raw); m != nil {
		ts = normalizeTS(m[1])
	}
	return model.Event{
		Timestamp:  ts,
		AgentType:  agentType,
		SessionID:  sessID,
		Workspace:  ws,
		Kind:       model.KindLog,
		Title:      "Oversized record not analyzed (over 512 KB) - inspect the source line",
		SourcePath: path,
		SourceLine: line,
	}
}

func summarizeArgs(tool string, m map[string]any) string {
	if len(m) == 0 {
		return ""
	}
	for _, key := range []string{"Path", "AbsolutePath", "TargetFile", "FilePath", "file_path", "notebook_path", "path", "pattern", "url", "query", "description", "SearchPath", "Role", "Url", "focus", "toolSummary"} {
		if v, ok := m[key].(string); ok && v != "" {
			if strings.Contains(v, `\`) || strings.Contains(v, `/`) {
				idx := strings.LastIndexAny(v, `\/`)
				if idx >= 0 && idx+1 < len(v) {
					return v[idx+1:]
				}
			}
			return clipLine(v, 70)
		}
	}
	if tool == "update_steps" {
		return "checklist updated"
	}
	return ""
}

func cleanWorkspace(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "[]" {
		return ""
	}
	var list []string
	if err := json.Unmarshal([]byte(s), &list); err == nil && len(list) > 0 {
		s = list[0]
	}
	s = strings.TrimPrefix(s, "file:///")
	s = strings.TrimPrefix(s, "file://")
	if decoded, err := url.PathUnescape(s); err == nil {
		s = decoded
	}
	return filepath.Base(filepath.FromSlash(s))
}

func rawMessageToText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var arr []any
	if err := json.Unmarshal(raw, &arr); err == nil {
		var parts []string
		for _, item := range arr {
			if obj, ok := item.(map[string]any); ok {
				if t, ok := obj["text"].(string); ok && t != "" {
					parts = append(parts, t)
				}
			}
		}
		return strings.Join(parts, "\n")
	}
	return string(raw)
}

func clipLine(s string, max int) string {
	s = security.Redact(s).Text
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")
	s = strings.TrimSpace(strings.Join(strings.Fields(s), " "))
	if len(s) > max {
		return security.ClipUTF8(s, max) + "…"
	}
	return s
}

func normalizeTS(ts string) string {
	ts = strings.TrimSpace(ts)
	if ts == "" {
		return time.Now().UTC().Format(time.RFC3339Nano)
	}
	if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		return t.UTC().Format(time.RFC3339Nano)
	}
	if t, err := time.Parse("2006-01-02 15:04:05.999999999-07:00", ts); err == nil {
		return t.UTC().Format(time.RFC3339Nano)
	}
	if t, err := time.Parse("2006-01-02 15:04:05", ts); err == nil {
		return t.UTC().Format(time.RFC3339Nano)
	}
	return ts
}

func intToStr(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
