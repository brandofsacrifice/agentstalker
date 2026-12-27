package adapters

import (
	"context"
	"os"
	"regexp"
	"sync"

	"github.com/brandofsacrifice/agentstalker/internal/config"
	"github.com/brandofsacrifice/agentstalker/internal/model"
	"github.com/brandofsacrifice/agentstalker/internal/security"
	"github.com/brandofsacrifice/agentstalker/internal/store"
)

// EmitFunc processes an event through redaction + deterministic risk rules before storing.
type EmitFunc func(model.Event)

// UpsertSessionFunc registers or updates session metadata.
type UpsertSessionFunc func(model.AgentSession)

// StatusFunc updates source health telemetry.
type StatusFunc func(model.SourceStatus)

// Manager orchestrates all built-in and custom strictly read-only adapters.
type Manager struct {
	store  *store.Store
	cfg    *config.Manager
	home   string
	ctx    context.Context
	cancel context.CancelFunc

	mu            sync.Mutex
	customCancels map[string]context.CancelFunc
	remoteCancels map[string]context.CancelFunc
}

// NewManager constructs an adapter manager bound to store and config.
func NewManager(st *store.Store, cfg *config.Manager) *Manager {
	home, _ := os.UserHomeDir()
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{
		store:         st,
		cfg:           cfg,
		home:          home,
		ctx:           ctx,
		cancel:        cancel,
		customCancels: make(map[string]context.CancelFunc),
		remoteCancels: make(map[string]context.CancelFunc),
	}
}

// Ingest runs the mandatory redaction -> capping -> rule evaluation -> store pipeline.
func (m *Manager) Ingest(ev model.Event) {
	redTotal := 0
	sawFixture := false
	typeSet := make(map[string]bool)
	scrub := func(s string) string {
		if s == "" {
			return s
		}
		res := security.Redact(s)
		if res.Synthetic {
			sawFixture = true
		}
		if res.Count > 0 {
			redTotal += res.Count
			for _, t := range res.Types {
				typeSet[t] = true
			}
		}
		return res.Text
	}

	ev.SessionTitle = scrub(ev.SessionTitle)
	ev.Workspace = scrub(ev.Workspace)
	ev.Title = scrub(ev.Title)
	ev.Command = scrub(ev.Command)
	ev.ArgsJSON = scrub(ev.ArgsJSON)
	ev.Body = scrub(ev.Body)

	if len(ev.Body) > security.MaxBodyBytes {
		capped, truncated := security.CapBody(ev.Body, security.MaxBodyBytes)
		ev.Body = capped
		ev.BodyTruncated = truncated
	}
	if len(ev.ArgsJSON) > security.MaxBodyBytes {
		capped, _ := security.CapBody(ev.ArgsJSON, security.MaxBodyBytes)
		ev.ArgsJSON = capped
	}

	ev.RedactedCount = redTotal
	ev.RedactedFixture = sawFixture && redTotal == 0

	// Test/demo file write actions contain fake secret fixtures by design.
	// Still keep text masked in UI, but classify them as synthetic instead of real leaks.
	if ev.RedactedCount > 0 && isTestFixtureWrite(ev) {
		ev.RedactedFixture = true
		ev.RedactedCount = 0
		ev.RedactedTypes = nil
	}
	if !ev.RedactedFixture && len(typeSet) > 0 {
		types := make([]string, 0, len(typeSet))
		for t := range typeSet {
			types = append(types, t)
		}
		ev.RedactedTypes = types
	}

	level, matches := security.EvaluateRules(&ev)
	if model.RiskRank(level) > model.RiskRank(ev.RiskLevel) {
		ev.RiskLevel = level
	}
	ev.RiskRules = matches

	m.store.Append(ev)
}

// Start launches all built-in and configured custom watchers in background goroutines.
func (m *Manager) Start() {
	ag := NewAntigravityAdapter(m.home, m.Ingest, m.store.UpsertSession, m.store.SetSource)
	cx := NewCodexAdapter(m.home, m.Ingest, m.store.UpsertSession, m.store.SetSource)
	cl := NewClaudeAdapter(m.home, m.Ingest, m.store.UpsertSession, m.store.SetSource)
	gb := NewGrokBotAdapter(m.home, m.Ingest, m.store.UpsertSession, m.store.SetSource)

	go ag.Run(m.ctx)
	go cx.Run(m.ctx)
	go cl.Run(m.ctx)
	go gb.Run(m.ctx)

	if m.cfg != nil {
		m.SyncWatchRules()
		for _, src := range m.cfg.CustomSources() {
			if src.Enabled {
				m.startCustom(src)
			}
		}
		for _, rsrc := range m.cfg.RemoteSources() {
			if rsrc.Enabled {
				m.startRemote(rsrc)
			}
		}
	}
}

// SyncWatchRules compiles and activates all user-defined local watchdog rules.
func (m *Manager) SyncWatchRules() {
	if m.cfg == nil {
		return
	}
	var compiled []security.CustomWatchRule
	for _, r := range m.cfg.WatchRules() {
		if !r.Enabled {
			continue
		}
		re, err := regexp.Compile("(?i)" + r.Pattern)
		if err != nil {
			continue
		}
		compiled = append(compiled, security.CustomWatchRule{
			ID:       r.ID,
			Name:     r.Name,
			Pattern:  re,
			Severity: model.RiskLevel(r.Severity),
		})
	}
	security.SetCustomWatchRules(compiled)
}

// WatchRules returns configured user watchdog rules.
func (m *Manager) WatchRules() []config.WatchRule {
	if m.cfg == nil {
		return nil
	}
	return m.cfg.WatchRules()
}

// AddWatchRule saves and immediately enables a custom watchdog trigger rule.
func (m *Manager) AddWatchRule(name, pattern, severity string) (config.WatchRule, error) {
	r, err := m.cfg.AddWatchRule(name, pattern, severity)
	if err != nil {
		return config.WatchRule{}, err
	}
	m.SyncWatchRules()
	return r, nil
}

// RemoveWatchRule removes and disables a custom watchdog trigger rule.
func (m *Manager) RemoveWatchRule(id string) error {
	if err := m.cfg.RemoveWatchRule(id); err != nil {
		return err
	}
	m.SyncWatchRules()
	return nil
}

// ScanOnce runs a synchronous single pass across built-in adapters (for --self-check).
func (m *Manager) ScanOnce() {
	ag := NewAntigravityAdapter(m.home, m.Ingest, m.store.UpsertSession, m.store.SetSource)
	cx := NewCodexAdapter(m.home, m.Ingest, m.store.UpsertSession, m.store.SetSource)
	cl := NewClaudeAdapter(m.home, m.Ingest, m.store.UpsertSession, m.store.SetSource)
	gb := NewGrokBotAdapter(m.home, m.Ingest, m.store.UpsertSession, m.store.SetSource)
	ag.ScanOnce()
	cx.ScanOnce()
	cl.ScanOnce()
	gb.ScanOnce()
}

// AddCustomSource persists and immediately starts a new custom local watcher.
func (m *Manager) AddCustomSource(name, agentType, path string) (config.CustomSource, error) {
	src, err := m.cfg.AddCustomSource(name, agentType, path)
	if err != nil {
		return config.CustomSource{}, err
	}
	m.store.UpsertSession(model.AgentSession{
		ID:        src.ID,
		AgentType: src.AgentType,
		Title:     src.Name,
		Workspace: "local",
		Status:    "idle",
	})
	m.startCustom(src)
	return src, nil
}

// RemoveCustomSource stops and removes a custom local watcher.
func (m *Manager) RemoveCustomSource(id string) error {
	m.mu.Lock()
	if cancel, ok := m.customCancels[id]; ok {
		cancel()
		delete(m.customCancels, id)
	}
	m.mu.Unlock()
	m.store.DeleteSource(id)
	m.store.DeleteSession(id)
	return m.cfg.RemoveCustomSource(id)
}

func (m *Manager) startCustom(src config.CustomSource) {
	cctx, ccancel := context.WithCancel(m.ctx)
	m.mu.Lock()
	if old, ok := m.customCancels[src.ID]; ok {
		old()
	}
	m.customCancels[src.ID] = ccancel
	m.mu.Unlock()
	ad := NewGenericAdapter(src, m.Ingest, m.store.UpsertSession, m.store.SetSource)
	go ad.Run(cctx)
}

// AddRemoteSource persists and immediately starts a pull-only Remote SSH log watcher.
func (m *Manager) AddRemoteSource(name, agentType, host string, port int, mode, target string) (config.RemoteSource, error) {
	src, err := m.cfg.AddRemoteSource(name, agentType, host, port, mode, target)
	if err != nil {
		return config.RemoteSource{}, err
	}
	m.startRemote(src)
	return src, nil
}

// RemoveRemoteSource stops and removes a Remote SSH log watcher.
func (m *Manager) RemoveRemoteSource(id string) error {
	m.mu.Lock()
	if cancel, ok := m.remoteCancels[id]; ok {
		cancel()
		delete(m.remoteCancels, id)
	}
	m.mu.Unlock()
	m.store.DeleteSource(id)
	m.store.DeleteSession(id)
	return m.cfg.RemoveRemoteSource(id)
}

// TestRemoteSource runs a read-only hardened SSH connectivity test without persisting the source.
func (m *Manager) TestRemoteSource(ctx context.Context, host string, port int, mode, target string) (string, error) {
	return TestSSHConnection(ctx, config.RemoteSource{
		Host:   host,
		Port:   port,
		Mode:   mode,
		Target: target,
	})
}

func (m *Manager) startRemote(src config.RemoteSource) {
	rctx, rcancel := context.WithCancel(m.ctx)
	m.mu.Lock()
	if old, ok := m.remoteCancels[src.ID]; ok {
		old()
	}
	m.remoteCancels[src.ID] = rcancel
	m.mu.Unlock()
	ad := NewRemoteSSHAdapter(src, m.Ingest, m.store.UpsertSession, m.store.SetSource)
	go ad.Run(rctx)
}

// Stop shuts down all active watcher goroutines cleanly.
func (m *Manager) Stop() {
	m.cancel()
}

func isTestFixtureWrite(ev model.Event) bool {
	if ev.Kind != model.KindAction {
		return false
	}
	l := ev.ToolName
	if l != "write_file" && l != "edit_file" {
		return false
	}
	args := ev.ArgsJSON
	return len(args) > 0 && (containsCI(args, "_test.go") || containsCI(args, "demo.go"))
}

func containsCI(s, sub string) bool {
	if len(sub) > len(s) {
		return false
	}
	for i := 0; i <= len(s)-len(sub); i++ {
		match := true
		for j := 0; j < len(sub); j++ {
			a, b := s[i+j], sub[j]
			if a >= 'A' && a <= 'Z' {
				a += 32
			}
			if b >= 'A' && b <= 'Z' {
				b += 32
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
