package adapters

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/brandofsacrifice/agentstalker/internal/config"
	"github.com/brandofsacrifice/agentstalker/internal/model"
	"github.com/brandofsacrifice/agentstalker/internal/security"
)

// GenericAdapter tails any user-registered *.jsonl or *.log file/glob read-only.
type GenericAdapter struct {
	src    config.CustomSource
	emit   EmitFunc
	upsert UpsertSessionFunc
	status StatusFunc

	mu       sync.Mutex
	offsets  map[string]int64
	lineNums map[string]int
	bytes    int64
	events   int64
	lastErr  string
}

func NewGenericAdapter(src config.CustomSource, emit EmitFunc, upsert UpsertSessionFunc, status StatusFunc) *GenericAdapter {
	return &GenericAdapter{
		src:      src,
		emit:     emit,
		upsert:   upsert,
		status:   status,
		offsets:  make(map[string]int64),
		lineNums: make(map[string]int),
	}
}

func (g *GenericAdapter) Run(ctx context.Context) {
	g.scan(true)
	g.reportStatus()
	tick := time.NewTicker(1500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			g.scan(false)
			g.reportStatus()
		}
	}
}

func (g *GenericAdapter) resolveFiles() ([]string, error) {
	if strings.ContainsAny(g.src.Path, "*?[") {
		return filepath.Glob(g.src.Path)
	}
	info, err := os.Stat(g.src.Path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{g.src.Path}, nil
	}
	entries, err := os.ReadDir(g.src.Path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		l := strings.ToLower(e.Name())
		if strings.HasSuffix(l, ".jsonl") || strings.HasSuffix(l, ".log") {
			out = append(out, filepath.Join(g.src.Path, e.Name()))
		}
	}
	return out, nil
}

func (g *GenericAdapter) scan(initial bool) {
	files, err := g.resolveFiles()
	if err != nil {
		g.mu.Lock()
		g.lastErr = err.Error()
		g.mu.Unlock()
		return
	}
	g.mu.Lock()
	g.lastErr = ""
	g.mu.Unlock()

	for _, f := range files {
		g.mu.Lock()
		off := g.offsets[f]
		lastLine := g.lineNums[f]
		g.mu.Unlock()
		tail := int64(0)
		if initial && off == 0 {
			tail = 128 * 1024
		}
		lines, newOff, newLastLine, _, err := security.ReadNumberedLinesFrom(f, off, lastLine, tail)
		if err != nil || (newOff == off && len(lines) == 0) {
			continue
		}
		delta := newOff - off
		if delta < 0 {
			delta = newOff
		}
		g.mu.Lock()
		g.offsets[f] = newOff
		g.lineNums[f] = newLastLine
		g.bytes += delta
		g.mu.Unlock()

		g.upsert(model.AgentSession{
			ID:         g.src.ID,
			AgentType:  "custom",
			Title:      g.src.Name,
			Status:     "active",
			SourcePath: f,
		})
		for _, nl := range lines {
			g.parseLine(f, nl.Line, nl.Text)
		}
	}
}

func (g *GenericAdapter) parseLine(path string, sourceLine int, raw string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return
	}
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	if strings.HasPrefix(trimmed, "{") {
		var m map[string]any
		if err := json.Unmarshal([]byte(trimmed), &m); err == nil {
			if t, ok := m["timestamp"].(string); ok {
				ts = normalizeTS(t)
			} else if t, ok := m["ts"].(string); ok {
				ts = normalizeTS(t)
			}
			kind := model.KindLog
			if k, ok := m["kind"].(string); ok {
				switch strings.ToUpper(k) {
				case "ACTION":
					kind = model.KindAction
				case "EXEC":
					kind = model.KindExec
				case "THINKING":
					kind = model.KindThinking
				case "ALERT", "ERROR":
					kind = model.KindAlert
				}
			}
			title := ""
			for _, key := range []string{"title", "message", "msg", "event", "command", "tool"} {
				if v, ok := m[key].(string); ok && v != "" {
					title = v
					break
				}
			}
			if title == "" {
				title = clipLine(trimmed, 96)
			}
			cmd, _ := m["command"].(string)
			tool, _ := m["tool"].(string)
			g.emit(model.Event{
				Timestamp:    ts,
				AgentType:    "custom",
				SessionID:    g.src.ID,
				SessionTitle: g.src.Name,
				Kind:         kind,
				ToolName:     tool,
				Command:      cmd,
				Title:        clipLine(title, 100),
				Body:         trimmed,
				SourcePath:   path,
				SourceLine:   sourceLine,
			})
			g.mu.Lock()
			g.events++
			g.mu.Unlock()
			return
		}
	}

	g.emit(model.Event{
		Timestamp:    ts,
		AgentType:    "custom",
		SessionID:    g.src.ID,
		SessionTitle: g.src.Name,
		Kind:         model.KindLog,
		Title:        clipLine(trimmed, 100),
		Body:         trimmed,
		SourcePath:   path,
		SourceLine:   sourceLine,
	})
	g.mu.Lock()
	g.events++
	g.mu.Unlock()
}

func (g *GenericAdapter) reportStatus() {
	g.mu.Lock()
	files := len(g.offsets)
	bytes := g.bytes
	events := g.events
	lastErr := g.lastErr
	g.mu.Unlock()

	st := "idle"
	if files > 0 {
		st = "watching"
	}
	if lastErr != "" {
		st = "missing"
	}
	g.status(model.SourceStatus{
		ID:            g.src.ID,
		Name:          g.src.Name,
		AgentType:     "custom",
		Path:          g.src.Path,
		Enabled:       g.src.Enabled,
		Status:        st,
		FilesTracked:  files,
		BytesRead:     bytes,
		EventsEmitted: events,
		LastError:     lastErr,
		Custom:        true,
	})
}
