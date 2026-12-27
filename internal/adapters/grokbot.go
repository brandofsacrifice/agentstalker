package adapters

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/brandofsacrifice/agentstalker/internal/model"
	"github.com/brandofsacrifice/agentstalker/internal/security"
)

var grokLineRe = regexp.MustCompile(`^\[([^\]]+)\]\s+(\d{4}-\d{2}-\d{2}T[^\s]+)\s+(.*)$`)

// GrokBotAdapter tails %USERPROFILE%\.grokbot\local-exec-daemon.log strictly read-only.
type GrokBotAdapter struct {
	logPath string
	emit    EmitFunc
	upsert  UpsertSessionFunc
	status  StatusFunc

	mu     sync.Mutex
	offset int64
	bytes  int64
	events int64
}

func NewGrokBotAdapter(home string, emit EmitFunc, upsert UpsertSessionFunc, status StatusFunc) *GrokBotAdapter {
	return &GrokBotAdapter{
		logPath: filepath.Join(home, ".grokbot", "local-exec-daemon.log"),
		emit:    emit,
		upsert:  upsert,
		status:  status,
	}
}

func (g *GrokBotAdapter) ID() string   { return "builtin-grokbot" }
func (g *GrokBotAdapter) Name() string { return "GrokBot Daemon" }
func (g *GrokBotAdapter) Path() string { return g.logPath }

func (g *GrokBotAdapter) Run(ctx context.Context) {
	g.ScanOnce()
	tick := time.NewTicker(1 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			g.read(false)
			g.reportStatus()
		}
	}
}

func (g *GrokBotAdapter) ScanOnce() {
	g.read(true)
	g.reportStatus()
}

func (g *GrokBotAdapter) read(initial bool) {
	g.mu.Lock()
	off := g.offset
	g.mu.Unlock()
	tail := int64(0)
	if initial && off == 0 {
		tail = 64 * 1024
	}
	lines, newOff, _, err := security.ReadLinesFrom(g.logPath, off, tail)
	if err != nil || (newOff == off && len(lines) == 0) {
		return
	}
	delta := newOff - off
	if delta < 0 {
		delta = newOff
	}
	g.mu.Lock()
	g.offset = newOff
	g.bytes += delta
	g.mu.Unlock()

	g.upsert(model.AgentSession{
		ID:        "grokbot-daemon",
		AgentType: "grokbot",
		Title:     "GrokBot Local Exec Daemon",
		Status:    "idle",
	})

	for _, line := range lines {
		ts := time.Now().UTC().Format(time.RFC3339Nano)
		comp := "daemon"
		msg := line
		if m := grokLineRe.FindStringSubmatch(line); len(m) == 4 {
			comp = m[1]
			ts = normalizeTS(m[2])
			msg = m[3]
		}
		lower := strings.ToLower(msg)
		kind := model.KindLog
		if strings.Contains(lower, "permissiondenied") || strings.Contains(lower, "failed") || strings.Contains(lower, "error") {
			kind = model.KindAlert
		}
		g.emit(model.Event{
			Timestamp:    ts,
			AgentType:    "grokbot",
			SessionID:    "grokbot-daemon",
			SessionTitle: "GrokBot Local Exec Daemon",
			Kind:         kind,
			ToolName:     comp,
			Title:        "[" + comp + "] " + clipLine(msg, 90),
			Body:         msg,
			SourcePath:   g.logPath,
		})
		g.mu.Lock()
		g.events++
		g.mu.Unlock()
	}
}

func (g *GrokBotAdapter) reportStatus() {
	g.mu.Lock()
	bytes := g.bytes
	events := g.events
	g.mu.Unlock()

	st := "missing"
	files := 0
	if _, err := os.Stat(g.logPath); err == nil {
		st = "watching"
		files = 1
	}
	g.status(model.SourceStatus{
		ID:            g.ID(),
		Name:          g.Name(),
		AgentType:     "grokbot",
		Path:          g.logPath,
		Enabled:       true,
		Status:        st,
		FilesTracked:  files,
		BytesRead:     bytes,
		EventsEmitted: events,
		Custom:        false,
	})
}
