package adapters

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/brandofsacrifice/agentstalker/internal/model"
	"github.com/brandofsacrifice/agentstalker/internal/security"
)

var (
	grokLineRe    = regexp.MustCompile(`^\[([^\]]+)\]\s+(\d{4}-\d{2}-\d{2}T[^\s]+)\s+(.*)$`)
	grokAttemptRe = regexp.MustCompile(`\battempt\s+\d+\b|\bafter\s+\d+\s*ms\b`)
)

// GrokBotAdapter tails %USERPROFILE%\.grokbot\local-exec-daemon.log strictly read-only.
// Reconnect/permission errors stay operational LOG events and consecutive repeats are collapsed
// so a retrying daemon never floods the Security Matrix.
type GrokBotAdapter struct {
	logPath string
	emit    EmitFunc
	upsert  UpsertSessionFunc
	status  StatusFunc

	mu         sync.Mutex
	offset     int64
	lineNum    int
	bytes      int64
	events     int64
	lastSig    string
	repeatCnt  int
	lastTS     string
	lastComp   string
	lastSample string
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
	lastLine := g.lineNum
	g.mu.Unlock()
	tail := int64(0)
	if initial && off == 0 {
		tail = 64 * 1024
	}
	lines, newOff, newLastLine, _, err := security.ReadNumberedLinesFrom(g.logPath, off, lastLine, tail)
	if err != nil || (newOff == off && len(lines) == 0) {
		return
	}
	delta := newOff - off
	if delta < 0 {
		delta = newOff
	}
	g.mu.Lock()
	g.offset = newOff
	g.lineNum = newLastLine
	g.bytes += delta
	g.mu.Unlock()

	g.upsert(model.AgentSession{
		ID:        "grokbot-daemon",
		AgentType: "grokbot",
		Title:     "GrokBot Local Exec Daemon",
		Status:    "idle",
	})

	for _, nl := range lines {
		line := nl.Text
		sourceLine := nl.Line
		ts := time.Now().UTC().Format(time.RFC3339Nano)
		comp := "daemon"
		msg := line
		if m := grokLineRe.FindStringSubmatch(line); len(m) == 4 {
			comp = m[1]
			ts = normalizeTS(m[2])
			msg = m[3]
		}
		sig := comp + "|" + grokAttemptRe.ReplaceAllString(strings.ToLower(msg), "#")

		g.mu.Lock()
		if sig == g.lastSig {
			g.repeatCnt++
			g.lastTS = ts
			if g.repeatCnt%25 == 0 {
				cnt := g.repeatCnt
				sample := g.lastSample
				g.mu.Unlock()
				g.emitEvent(ts, comp, fmt.Sprintf("[%s] (repeated ×%d) %s", comp, cnt, clipLine(sample, 78)), sample, sourceLine)
				continue
			}
			g.mu.Unlock()
			continue
		}
		prevCnt := g.repeatCnt
		prevComp := g.lastComp
		prevSample := g.lastSample
		prevTS := g.lastTS
		g.lastSig = sig
		g.repeatCnt = 0
		g.lastComp = comp
		g.lastSample = msg
		g.lastTS = ts
		g.mu.Unlock()

		if prevCnt > 1 && prevCnt%25 != 0 {
			g.emitEvent(prevTS, prevComp, fmt.Sprintf("[%s] (suppressed %d duplicate retries) %s", prevComp, prevCnt, clipLine(prevSample, 70)), prevSample, sourceLine)
		}

		// Keep daemon reconnect/permission errors as operational LOG (never high-severity ALERT).
		g.emitEvent(ts, comp, "["+comp+"] "+clipLine(msg, 90), msg, sourceLine)
	}
}

func (g *GrokBotAdapter) emitEvent(ts, comp, title, body string, sourceLine int) {
	g.emit(model.Event{
		Timestamp:    ts,
		AgentType:    "grokbot",
		SessionID:    "grokbot-daemon",
		SessionTitle: "GrokBot Local Exec Daemon",
		Kind:         model.KindLog,
		ToolName:     comp,
		Title:        title,
		Body:         body,
		SourcePath:   g.logPath,
		SourceLine:   sourceLine,
	})
	g.mu.Lock()
	g.events++
	g.mu.Unlock()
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
