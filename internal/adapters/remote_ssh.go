package adapters

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/brandofsacrifice/agentstalker/internal/config"
	"github.com/brandofsacrifice/agentstalker/internal/model"
	"github.com/brandofsacrifice/agentstalker/internal/security"
)

var (
	// Matches Python/Hermes-style structured log lines:
	// "2026-12-27 13:08:31,101 INFO module.name: message..."
	pyLogLineRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)\s+(DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL)\s+([^:]{1,64}):\s*(.*)$`)
)

// RemoteSSHAdapter streams remote read-only agent logs via the OS ssh binary.
// It is strictly pull-only, opens zero listening ports, stores zero SSH keys/passwords,
// and routes every line through AgentStalker's mandatory redaction and rules pipeline.
type RemoteSSHAdapter struct {
	src    config.RemoteSource
	emit   EmitFunc
	upsert UpsertSessionFunc
	status StatusFunc

	mu           sync.Mutex
	state        string
	bytes        int64
	events       int64
	lineCount    int
	lastErr      string
	hasConnected bool
	recentHashes [][32]byte
	seenHashes   map[[32]byte]int
}

// NewRemoteSSHAdapter builds a pull-only RemoteSSHAdapter for src.
func NewRemoteSSHAdapter(src config.RemoteSource, emit EmitFunc, upsert UpsertSessionFunc, status StatusFunc) *RemoteSSHAdapter {
	return &RemoteSSHAdapter{
		src:        src,
		emit:       emit,
		upsert:     upsert,
		status:     status,
		state:      "idle",
		seenHashes: make(map[[32]byte]int),
	}
}

// BuildSSHArgs validates src defensively and builds hardened ssh arguments.
// Never uses a local shell (invoked directly via exec.CommandContext).
func BuildSSHArgs(src config.RemoteSource) ([]string, error) {
	host, err := config.ValidateSSHHost(src.Host)
	if err != nil {
		return nil, err
	}
	if src.Port < 0 || src.Port > 65535 {
		return nil, errors.New("SSH port must be between 1 and 65535")
	}
	mode, err := config.ValidateRemoteMode(src.Mode)
	if err != nil {
		return nil, err
	}
	target, err := config.ValidateRemoteTarget(mode, src.Target)
	if err != nil {
		return nil, err
	}

	args := []string{
		"-T",
		"-n",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "PermitLocalCommand=no",
		"-o", "ConnectTimeout=8",
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=3",
	}
	if src.Port > 0 {
		args = append(args, "-p", strconv.Itoa(src.Port))
	}
	args = append(args, "--", host)

	switch mode {
	case "file":
		if strings.HasPrefix(target, "~/") {
			rest := strings.TrimPrefix(target, "~/")
			args = append(args, fmt.Sprintf(`tail -n 120 -F -- "$HOME/"'%s'`, rest))
		} else {
			args = append(args, fmt.Sprintf(`tail -n 120 -F -- '%s'`, target))
		}
	case "journald":
		args = append(args, fmt.Sprintf(`journalctl -u '%s' -n 120 -f -o json --no-pager`, target))
	case "forced":
		// Server-side authorized_keys command="..." determines the exact read-only stream.
	}
	return args, nil
}

// BuildSSHTestArgs builds a read-only connectivity check command using the exact same
// hardened SSH flags as streaming. For forced mode it leaves the remote command empty.
func BuildSSHTestArgs(src config.RemoteSource) ([]string, error) {
	host, err := config.ValidateSSHHost(src.Host)
	if err != nil {
		return nil, err
	}
	if src.Port < 0 || src.Port > 65535 {
		return nil, errors.New("SSH port must be between 1 and 65535")
	}
	mode, err := config.ValidateRemoteMode(src.Mode)
	if err != nil {
		return nil, err
	}
	target, err := config.ValidateRemoteTarget(mode, src.Target)
	if err != nil {
		return nil, err
	}

	connectTimeout := "6"
	if mode == "forced" {
		connectTimeout = "4"
	}
	args := []string{
		"-T",
		"-n",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "PermitLocalCommand=no",
		"-o", "ConnectTimeout=" + connectTimeout,
	}
	if src.Port > 0 {
		args = append(args, "-p", strconv.Itoa(src.Port))
	}
	args = append(args, "--", host)

	switch mode {
	case "file":
		if strings.HasPrefix(target, "~/") {
			rest := strings.TrimPrefix(target, "~/")
			args = append(args, fmt.Sprintf(`test -r "$HOME/"'%s' && echo agentstalker-ok`, rest))
		} else {
			args = append(args, fmt.Sprintf(`test -r '%s' && echo agentstalker-ok`, target))
		}
	case "journald":
		args = append(args, fmt.Sprintf(`journalctl -u '%s' -n 1 --no-pager >/dev/null && echo agentstalker-ok`, target))
	case "forced":
		// Forced-command key streams immediately; TestSSHConnection cancels after 2.5s.
	}
	return args, nil
}

// TestSSHConnection validates connectivity and readability using hardened read-only SSH flags.
// Any error text is redacted through security.Redact before returning.
func TestSSHConnection(ctx context.Context, src config.RemoteSource) (string, error) {
	args, err := BuildSSHTestArgs(src)
	if err != nil {
		return "", err
	}
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		return "", errors.New("ssh client not found in PATH")
	}

	if src.Mode == "forced" {
		fctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		cmd := exec.CommandContext(fctx, sshBin, args...)
		hideCmdWindow(cmd)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return "", errors.New(security.Redact(err.Error()).Text)
		}
		var stderrBuf bytes.Buffer
		cmd.Stderr = &limitedWriter{buf: &stderrBuf, limit: 1024}
		if err := cmd.Start(); err != nil {
			return "", errors.New(security.Redact(err.Error()).Text)
		}
		gotByte := make(chan bool, 1)
		go func() {
			var b [1]byte
			n, _ := stdout.Read(b[:])
			if n > 0 {
				gotByte <- true
				cancel()
				return
			}
			gotByte <- false
		}()
		received := <-gotByte
		waitErr := cmd.Wait()
		if received {
			return "Forced-command SSH stream connected successfully.", nil
		}
		if waitErr == nil {
			return "Forced-command SSH handshake succeeded.", nil
		}
		if fctx.Err() == context.DeadlineExceeded {
			return "", errors.New("SSH connection timed out before receiving stream output; verify host reachability and forced-command key")
		}
		msg := strings.TrimSpace(stderrBuf.String())
		if msg == "" {
			msg = waitErr.Error()
		}
		return "", errors.New(security.Redact(msg).Text)
	}

	tctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, sshBin, args...)
	hideCmdWindow(cmd)
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &limitedWriter{buf: &stdoutBuf, limit: 512}
	cmd.Stderr = &limitedWriter{buf: &stderrBuf, limit: 1024}
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderrBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", errors.New(security.Redact(msg).Text)
	}
	if strings.Contains(stdoutBuf.String(), "agentstalker-ok") {
		return "Connected · remote target is readable.", nil
	}
	return "SSH connected.", nil
}

// Run streams remote log lines until ctx is cancelled, reconnecting with exponential backoff.
func (r *RemoteSSHAdapter) Run(ctx context.Context) {
	r.upsert(model.AgentSession{
		ID:        r.src.ID,
		AgentType: r.src.AgentType,
		Title:     r.src.Name,
		Workspace: r.src.Host,
		Status:    "idle",
	})
	r.reportStatus()

	backoff := 2 * time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		started := time.Now()
		err := r.streamOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) >= 30*time.Second {
			backoff = 2 * time.Second
		}
		r.mu.Lock()
		if err != nil {
			r.state = "error"
			r.lastErr = clipLine(security.Redact(err.Error()).Text, 160)
		} else {
			r.state = "idle"
		}
		stNow := r.state
		r.mu.Unlock()
		r.upsert(model.AgentSession{
			ID:           r.src.ID,
			AgentType:    r.src.AgentType,
			Title:        r.src.Name,
			Workspace:    r.src.Host,
			Status:       stNow,
			LastActivity: time.Now().UTC().Format(time.RFC3339Nano),
		})
		r.reportStatus()

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff *= 2
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

func (r *RemoteSSHAdapter) streamOnce(ctx context.Context) error {
	args, err := BuildSSHArgs(r.src)
	if err != nil {
		return err
	}
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		return errors.New("ssh client not found in PATH")
	}

	cmd := exec.CommandContext(ctx, sshBin, args...)
	hideCmdWindow(cmd)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &limitedWriter{buf: &stderrBuf, limit: 2048}

	if err := cmd.Start(); err != nil {
		return err
	}

	r.mu.Lock()
	r.state = "watching"
	r.lastErr = ""
	isReconnect := r.hasConnected
	r.hasConnected = true
	r.mu.Unlock()
	dedupWindow := 0
	if isReconnect {
		dedupWindow = 150
	}
	r.upsert(model.AgentSession{
		ID:           r.src.ID,
		AgentType:    r.src.AgentType,
		Title:        r.src.Name,
		Workspace:    r.src.Host,
		Status:       "active",
		LastActivity: time.Now().UTC().Format(time.RFC3339Nano),
	})
	r.reportStatus()

	reader := bufio.NewReaderSize(stdout, 64*1024)
	lastReport := time.Now()
	for {
		raw, truncated, readErr := readBoundedSSHLine(reader, security.MaxLineBytes)
		if len(raw) > 0 {
			trimmed := strings.TrimRight(string(raw), "\r\n")
			r.mu.Lock()
			r.bytes += int64(len(raw))
			r.lineCount++
			lineNo := r.lineCount
			r.mu.Unlock()
			if trimmed != "" {
				if truncated {
					trimmed += " [line truncated]"
				}
				if r.shouldSkipReplay(trimmed, dedupWindow > 0) {
					if dedupWindow > 0 {
						dedupWindow--
					}
					if readErr != nil {
						break
					}
					continue
				}
				if dedupWindow > 0 {
					dedupWindow--
				}
				if ev, ok := ParseRemoteLine(r.src, lineNo, trimmed); ok {
					r.emit(ev)
					r.mu.Lock()
					r.events++
					r.mu.Unlock()
				}
			}
			if time.Since(lastReport) >= time.Second {
				r.reportStatus()
				lastReport = time.Now()
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				break
			}
			break
		}
	}

	waitErr := cmd.Wait()
	if waitErr != nil && ctx.Err() == nil {
		msg := strings.TrimSpace(stderrBuf.String())
		if msg != "" {
			return errors.New(msg)
		}
		return waitErr
	}
	return nil
}

// shouldSkipReplay skips lines already seen during a reconnect replay window
// and records new line hashes in a bounded 256-entry ring.
func (r *RemoteSSHAdapter) shouldSkipReplay(line string, checkDedup bool) bool {
	sum := sha256.Sum256([]byte(line))
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seenHashes == nil {
		r.seenHashes = make(map[[32]byte]int)
	}
	if checkDedup && r.seenHashes[sum] > 0 {
		return true
	}
	r.recentHashes = append(r.recentHashes, sum)
	r.seenHashes[sum]++
	if len(r.recentHashes) > 256 {
		old := r.recentHashes[0]
		r.recentHashes = r.recentHashes[1:]
		if r.seenHashes[old] <= 1 {
			delete(r.seenHashes, old)
		} else {
			r.seenHashes[old]--
		}
	}
	return false
}

func readBoundedSSHLine(r *bufio.Reader, limit int) (data []byte, truncated bool, err error) {
	var buf bytes.Buffer
	for {
		frag, readErr := r.ReadSlice('\n')
		if len(frag) > 0 {
			if buf.Len() < limit {
				remain := limit - buf.Len()
				if len(frag) > remain {
					buf.Write(frag[:remain])
					truncated = true
				} else {
					buf.Write(frag)
				}
			} else {
				truncated = true
			}
		}
		if readErr != bufio.ErrBufferFull {
			return buf.Bytes(), truncated, readErr
		}
	}
}

// ParseRemoteLine normalizes a single remote log line into a model.Event.
// Supports journald JSON, generic JSONL, Python/Hermes structured logs, and plain text.
func ParseRemoteLine(src config.RemoteSource, lineNo int, raw string) (model.Event, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return model.Event{}, false
	}
	sourceLabel := fmt.Sprintf("ssh://%s/%s", src.Host, src.Target)
	if src.Mode == "forced" {
		sourceLabel = fmt.Sprintf("ssh://%s [forced]", src.Host)
	} else if src.Mode == "journald" {
		sourceLabel = fmt.Sprintf("ssh://%s [journald:%s]", src.Host, src.Target)
	}

	ev := model.Event{
		Timestamp:    time.Now().UTC().Format(time.RFC3339Nano),
		AgentType:    src.AgentType,
		SessionID:    src.ID,
		SessionTitle: src.Name,
		Workspace:    src.Host,
		Kind:         model.KindLog,
		SourcePath:   sourceLabel,
		SourceLine:   lineNo,
	}

	if strings.HasPrefix(trimmed, "{") {
		var m map[string]any
		if err := json.Unmarshal([]byte(trimmed), &m); err == nil {
			// journald JSON output (-o json)
			if msg, hasMsg := m["MESSAGE"].(string); hasMsg {
				if tsRaw, ok := m["__REALTIME_TIMESTAMP"].(string); ok {
					if usec, err := strconv.ParseInt(tsRaw, 10, 64); err == nil {
						ev.Timestamp = time.UnixMicro(usec).UTC().Format(time.RFC3339Nano)
					}
				}
				if unit, ok := m["_SYSTEMD_UNIT"].(string); ok && unit != "" {
					ev.ToolName = unit
				}
				if prio, ok := m["PRIORITY"].(string); ok && (prio == "0" || prio == "1" || prio == "2" || prio == "3") {
					ev.Kind = model.KindAlert
				}
				ev.Title = clipLine(msg, 104)
				ev.Body = msg
				return ev, true
			}

			// Generic JSONL record
			if t, ok := m["timestamp"].(string); ok {
				ev.Timestamp = normalizeTS(t)
			} else if t, ok := m["ts"].(string); ok {
				ev.Timestamp = normalizeTS(t)
			}
			if k, ok := m["kind"].(string); ok {
				switch strings.ToUpper(k) {
				case "ACTION":
					ev.Kind = model.KindAction
				case "EXEC":
					ev.Kind = model.KindExec
				case "THINKING":
					ev.Kind = model.KindThinking
				case "ALERT", "ERROR":
					ev.Kind = model.KindAlert
				case "SYSTEM":
					ev.Kind = model.KindSystem
				}
			}
			if cmd, ok := m["command"].(string); ok {
				ev.Command = cmd
			}
			if tool, ok := m["tool"].(string); ok {
				ev.ToolName = tool
			}
			title := ""
			for _, key := range []string{"title", "message", "msg", "event", "command", "tool"} {
				if v, ok := m[key].(string); ok && v != "" {
					title = v
					break
				}
			}
			if title == "" {
				title = trimmed
			}
			ev.Title = clipLine(title, 104)
			ev.Body = trimmed
			return ev, true
		}
	}

	// Python / Hermes structured log line
	if sm := pyLogLineRe.FindStringSubmatch(trimmed); len(sm) == 5 {
		tsNorm := strings.ReplaceAll(strings.ReplaceAll(sm[1], " ", "T"), ",", ".")
		ev.Timestamp = normalizeTS(tsNorm)
		level := strings.ToUpper(sm[2])
		logger := strings.TrimSpace(sm[3])
		msg := strings.TrimSpace(sm[4])
		ev.ToolName = logger
		ev.Title = clipLine("["+logger+"] "+msg, 104)
		ev.Body = trimmed
		switch level {
		case "ERROR", "CRITICAL":
			ev.Kind = model.KindAlert
		case "DEBUG":
			ev.Kind = model.KindSystem
		default:
			low := strings.ToLower(logger + " " + msg)
			if strings.Contains(low, "mem_trim") || strings.Contains(low, "read pool stats") {
				ev.Kind = model.KindSystem
			}
		}
		return ev, true
	}

	ev.Title = clipLine(trimmed, 104)
	ev.Body = trimmed
	return ev, true
}

func (r *RemoteSSHAdapter) reportStatus() {
	r.mu.Lock()
	st := r.state
	bytes := r.bytes
	events := r.events
	lastErr := r.lastErr
	r.mu.Unlock()

	loc := fmt.Sprintf("ssh://%s [%s:%s]", r.src.Host, r.src.Mode, r.src.Target)
	if r.src.Mode == "forced" {
		loc = fmt.Sprintf("ssh://%s [forced]", r.src.Host)
	}
	files := 0
	if st == "watching" {
		files = 1
	}
	r.status(model.SourceStatus{
		ID:            r.src.ID,
		Name:          r.src.Name,
		AgentType:     r.src.AgentType,
		Path:          loc,
		Enabled:       r.src.Enabled,
		Status:        st,
		FilesTracked:  files,
		BytesRead:     bytes,
		EventsEmitted: events,
		LastError:     lastErr,
		Custom:        true,
	})
}

type limitedWriter struct {
	buf   *bytes.Buffer
	limit int
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	remain := w.limit - w.buf.Len()
	if remain > 0 {
		if len(p) > remain {
			w.buf.Write(p[:remain])
		} else {
			w.buf.Write(p)
		}
	}
	return len(p), nil
}
