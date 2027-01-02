package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/brandofsacrifice/nulliris/internal/model"
	"github.com/brandofsacrifice/nulliris/internal/security"
	"github.com/brandofsacrifice/nulliris/internal/triage"
)

type flaggedEntry struct {
	findingID    string
	domain       string
	severity     model.RiskLevel
	ruleID       string
	title        string
	summary      string
	advice       string
	agentType    string
	sessionID    string
	sessionTitle string
	sourcePath   string
	sourceLine   int
	command      string
	eventID      uint64
	timestamp    string
	count        int
}

const (
	// DefaultCapacity keeps memory footprint bounded (~25-35 MB max for 50k events).
	DefaultCapacity = 50000
	// SparkWindowSec is the rolling window for the top telemetry heartbeat chart.
	SparkWindowSec = 60
)

// Store is a thread-safe bounded ring buffer with session metadata, command stats,
// rolling heartbeat buckets, security counters, and batched delta pub/sub.
type Store struct {
	mu       sync.RWMutex
	capacity int
	buf      []model.Event
	head     int
	count    int
	nextID   uint64

	sessions       map[string]*model.AgentSession
	sessionTokens  map[string]map[int]bool // sessionID -> seen step indices (avoid double-counting)
	commands       map[string]*model.CommandStat
	sources        map[string]model.SourceStatus
	processes      []model.ProcessInfo
	agentResources []model.AgentResourceSummary

	redactionByType  map[string]int
	redactionHits    []model.RedactionHit
	secretsTotal     int64
	alertsBySeverity map[string]int
	secAlertsBySev   map[string]int
	opAlertsTotal    int
	alertsByCategory map[string]int
	flaggedByID      map[string]*flaggedEntry
	counts           model.EventCounts

	triageMgr        *triage.Manager
	openFindingsPath string
	lastSnapshotHash string

	spark [SparkWindowSec]model.SparkBucket

	// Security self-audit metadata
	styleHash       string
	scriptHash      string
	zeroWinLoader   bool
	demoMode        bool
	devToolsEnabled bool
	engineVersion   string

	// Batched push callback
	pendingMu sync.Mutex
	pending   []model.Event
	dirtyMeta bool
	onDelta   func(model.DeltaBatch)
	stopCh    chan struct{}
	flushOnce sync.Once
}

// New creates a Store with the specified ring-buffer capacity.
func New(capacity int, version string) *Store {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	return &Store{
		capacity:         capacity,
		buf:              make([]model.Event, capacity),
		nextID:           1,
		sessions:         make(map[string]*model.AgentSession),
		sessionTokens:    make(map[string]map[int]bool),
		commands:         make(map[string]*model.CommandStat),
		sources:          make(map[string]model.SourceStatus),
		redactionByType:  make(map[string]int),
		alertsBySeverity: map[string]int{"critical": 0, "high": 0, "warn": 0},
		secAlertsBySev:   map[string]int{"critical": 0, "high": 0, "warn": 0},
		alertsByCategory: make(map[string]int),
		flaggedByID:      make(map[string]*flaggedEntry),
		engineVersion:    version,
		stopCh:           make(chan struct{}),
	}
}

// SetSecurityMeta records runtime hardening metadata shown in the Security Self-Audit modal.
func (s *Store) SetSecurityMeta(styleHash, scriptHash string, zeroWinLoader, demoMode, devTools bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.styleHash = styleHash
	s.scriptHash = scriptHash
	s.zeroWinLoader = zeroWinLoader
	s.demoMode = demoMode
	s.devToolsEnabled = devTools
}

// SetTriage attaches the persistent triage manager and open_findings.json snapshot path.
func (s *Store) SetTriage(mgr *triage.Manager, openFindingsPath string) {
	s.mu.Lock()
	s.triageMgr = mgr
	s.openFindingsPath = openFindingsPath
	s.mu.Unlock()
}

// Triage returns the attached triage manager (may be nil in unit tests).
func (s *Store) Triage() *triage.Manager {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.triageMgr
}

// SetDeltaCallback registers a push consumer notified every 120ms with batched new events.
func (s *Store) SetDeltaCallback(fn func(model.DeltaBatch)) {
	s.flushOnce.Do(func() {
		s.mu.Lock()
		s.onDelta = fn
		s.mu.Unlock()
		go s.flushLoop()
	})
}

// Close stops the background delta batching goroutine.
func (s *Store) Close() {
	select {
	case <-s.stopCh:
	default:
		close(s.stopCh)
	}
}

// UpsertSession creates or updates metadata for an agent session.
func (s *Store) UpsertSession(in model.AgentSession) {
	in.Title = security.Redact(in.Title).Text
	in.Workspace = security.Redact(in.Workspace).Text
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.sessions[in.ID]
	if !ok {
		if in.HighestRisk == "" {
			in.HighestRisk = model.RiskInfo
		}
		if in.Status == "" {
			in.Status = "idle"
		}
		cp := in
		s.sessions[in.ID] = &cp
		s.markMetaDirty()
		return
	}
	if in.ParentID != "" {
		cur.ParentID = in.ParentID
	}
	if in.NestingDepth > cur.NestingDepth {
		cur.NestingDepth = in.NestingDepth
	}
	if in.Title != "" && (cur.Title == "" || strings.HasPrefix(cur.Title, "Session ") || len(in.Title) > 0) {
		cur.Title = in.Title
	}
	if in.Workspace != "" {
		cur.Workspace = in.Workspace
	}
	if in.Status != "" {
		cur.Status = in.Status
	}
	if in.LastActivity != "" && in.LastActivity > cur.LastActivity {
		cur.LastActivity = in.LastActivity
	}
	if in.SourcePath != "" {
		cur.SourcePath = in.SourcePath
	}
	s.markMetaDirty()
}

// Append stores a redacted, rule-evaluated event in the ring buffer and updates all stats.
func (s *Store) Append(ev model.Event) model.Event {
	s.mu.Lock()
	ev.ID = s.nextID
	s.nextID++
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if ev.RiskLevel == "" {
		ev.RiskLevel = model.RiskInfo
	}

	// Assign deterministic FindingID before writing into the ring buffer.
	if model.RiskRank(ev.RiskLevel) >= model.RiskRank(model.RiskWarn) && len(ev.RiskRules) > 0 {
		keyText := ev.Command
		if keyText == "" {
			keyText = strings.Join(append([]string{ev.Title}, security.ToolPaths(ev.ArgsJSON)...), "|")
		}
		ev.FindingID = triage.RuleFindingID(ev.RiskRules[0].RuleID, ev.SessionID, keyText)
	} else if ev.RedactedCount > 0 && len(ev.RedactedTypes) > 0 {
		ev.FindingID = triage.SecretFindingID(ev.RedactedTypes[0], ev.SessionID, ev.SourcePath, ev.SourceLine)
	}

	// Write into circular buffer.
	if s.count < s.capacity {
		idx := (s.head + s.count) % s.capacity
		s.buf[idx] = ev
		s.count++
	} else {
		s.buf[s.head] = ev
		s.head = (s.head + 1) % s.capacity
	}

	// Update kind counts.
	s.counts.Total++
	switch ev.Kind {
	case model.KindAction:
		s.counts.Actions++
	case model.KindExec:
		s.counts.Exec++
	case model.KindThinking:
		s.counts.Thinking++
	case model.KindLog:
		s.counts.Logs++
	case model.KindResponse:
		s.counts.Response++
	case model.KindAlert:
		s.counts.Alerts++
	case model.KindSystem:
		s.counts.System++
	}

	snapshotChanged := false
	// Update redaction stats & safe provenance ring (ZERO raw secret values).
	if ev.RedactedCount > 0 {
		s.secretsTotal += int64(ev.RedactedCount)
		for _, t := range ev.RedactedTypes {
			s.redactionByType[t]++
			fid := triage.SecretFindingID(t, ev.SessionID, ev.SourcePath, ev.SourceLine)
			hit := model.RedactionHit{
				EventID:      ev.ID,
				Timestamp:    ev.Timestamp,
				RuleType:     t,
				Label:        security.DetectorLabel(t),
				AgentType:    ev.AgentType,
				SessionID:    ev.SessionID,
				SessionTitle: ev.SessionTitle,
				SourcePath:   ev.SourcePath,
				SourceLine:   ev.SourceLine,
				FindingID:    fid,
				Count:        1,
			}
			s.redactionHits = append(s.redactionHits, hit)
			if len(s.redactionHits) > 100 {
				s.redactionHits = s.redactionHits[len(s.redactionHits)-100:]
			}
		}
		snapshotChanged = true
	}

	// Update risk counters separated by domain (security vs operational).
	if model.RiskRank(ev.RiskLevel) >= model.RiskRank(model.RiskWarn) {
		s.alertsBySeverity[string(ev.RiskLevel)]++
		highestSec := ""
		hasOp := false
		for _, r := range ev.RiskRules {
			s.alertsByCategory[r.Category]++
			if r.Domain == "operational" {
				hasOp = true
			} else {
				if highestSec == "" || model.RiskRank(r.Severity) > model.RiskRank(model.RiskLevel(highestSec)) {
					highestSec = string(r.Severity)
				}
			}
		}
		if highestSec != "" {
			s.secAlertsBySev[highestSec]++
		} else if hasOp {
			s.opAlertsTotal++
		}
		if ev.FindingID != "" && len(ev.RiskRules) > 0 {
			primary := ev.RiskRules[0]
			dom := primary.Domain
			if dom == "" {
				dom = "security"
			}
			sev := ev.RiskLevel
			if highestSec != "" {
				sev = model.RiskLevel(highestSec)
			}
			fe, exists := s.flaggedByID[ev.FindingID]
			if !exists {
				fe = &flaggedEntry{
					findingID: ev.FindingID,
					domain:    dom,
					severity:  sev,
					ruleID:    primary.RuleID,
				}
				s.flaggedByID[ev.FindingID] = fe
			}
			fe.count++
			if model.RiskRank(sev) > model.RiskRank(fe.severity) {
				fe.severity = sev
			}
			fe.title = primary.Title
			if fe.title == "" {
				fe.title = ev.Title
			}
			fe.summary = primary.Summary
			if fe.summary == "" {
				fe.summary = primary.Description
			}
			fe.advice = primary.Advice
			fe.agentType = ev.AgentType
			fe.sessionID = ev.SessionID
			fe.sessionTitle = ev.SessionTitle
			fe.sourcePath = ev.SourcePath
			fe.sourceLine = ev.SourceLine
			fe.command = ev.Command
			fe.eventID = ev.ID
			fe.timestamp = ev.Timestamp
			snapshotChanged = true
		}
	}

	// Update session metrics.
	if ev.SessionID != "" {
		sess, ok := s.sessions[ev.SessionID]
		if !ok {
			title := ev.SessionTitle
			if title == "" {
				title = shortSessionID(ev.SessionID)
			}
			sess = &model.AgentSession{
				ID:           ev.SessionID,
				ParentID:     ev.ParentSessionID,
				AgentType:    ev.AgentType,
				Title:        title,
				Workspace:    ev.Workspace,
				Status:       "active",
				LastActivity: ev.Timestamp,
				HighestRisk:  model.RiskInfo,
				SourcePath:   ev.SourcePath,
			}
			s.sessions[ev.SessionID] = sess
		}
		sess.EventCount++
		if derivesStatus(sess.AgentType) {
			sess.Status = "active" // sessionsLocked demotes it once activity goes stale
		}
		if ev.Timestamp > sess.LastActivity {
			sess.LastActivity = ev.Timestamp
		}
		if ev.SessionTitle != "" && (sess.Title == "" || strings.HasPrefix(sess.Title, "Session ")) {
			sess.Title = ev.SessionTitle
		}
		if ev.ParentSessionID != "" && sess.ParentID == "" {
			sess.ParentID = ev.ParentSessionID
		}
		if ev.Workspace != "" && sess.Workspace == "" {
			sess.Workspace = ev.Workspace
		}
		switch ev.Kind {
		case model.KindAction:
			sess.ActionCount++
		case model.KindExec:
			sess.ExecCount++
		case model.KindThinking:
			sess.ThinkingCount++
		case model.KindAlert:
			sess.AlertCount++
		}
		if model.RiskRank(ev.RiskLevel) >= model.RiskRank(model.RiskHigh) {
			sess.AlertCount++
		}
		if hasSecurityRule(ev.RiskRules) {
			secMax := highestSecurityRisk(ev.RiskRules)
			if model.RiskRank(secMax) > model.RiskRank(sess.HighestRisk) {
				sess.HighestRisk = secMax
			}
		} else if model.RiskRank(ev.RiskLevel) > model.RiskRank(sess.HighestRisk) && sess.HighestRisk == model.RiskInfo {
			sess.HighestRisk = model.RiskWarn
		}
		// Deduplicate token attribution per step index.
		if ev.InputTokens > 0 || ev.OutputTokens > 0 || ev.CacheReadTokens > 0 {
			key := ev.StepIndex
			if key == 0 {
				sess.InputTokens += ev.InputTokens
				sess.CacheReadTokens += ev.CacheReadTokens
				sess.OutputTokens += ev.OutputTokens
			} else {
				seen, exists := s.sessionTokens[ev.SessionID]
				if !exists {
					seen = make(map[int]bool)
					s.sessionTokens[ev.SessionID] = seen
				}
				if !seen[key] {
					seen[key] = true
					sess.InputTokens += ev.InputTokens
					sess.CacheReadTokens += ev.CacheReadTokens
					sess.OutputTokens += ev.OutputTokens
				}
			}
		}
	}

	// Track deduplicated executable / command ledger.
	if ev.Kind == model.KindExec && ev.Command != "" {
		cmdKey := normalizeCommandKey(ev.Command)
		st, ok := s.commands[cmdKey]
		if !ok {
			if len(s.commands) < 500 {
				st = &model.CommandStat{
					Command:     cmdKey,
					Binary:      extractBinary(ev.Command),
					HighestRisk: model.RiskInfo,
				}
				s.commands[cmdKey] = st
			}
		}
		if st != nil {
			st.Count++
			st.LastSeen = ev.Timestamp
			st.LastAgent = ev.AgentType
			st.LastSession = ev.SessionTitle
			if model.RiskRank(ev.RiskLevel) > model.RiskRank(st.HighestRisk) {
				st.HighestRisk = ev.RiskLevel
			}
			if ev.ExitCode != nil && *ev.ExitCode != 0 {
				st.ErrorCount++
			}
		}
	}

	// Update rolling 60s heartbeat sparkline bucket.
	nowSec := time.Now().Unix()
	slot := int(nowSec % SparkWindowSec)
	if s.spark[slot].Timestamp != nowSec {
		s.spark[slot] = model.SparkBucket{Timestamp: nowSec}
	}
	if ev.Kind == model.KindAction || ev.Kind == model.KindExec {
		s.spark[slot].Actions++
	}
	if ev.Kind == model.KindThinking {
		s.spark[slot].Thinking++
	}
	if model.RiskRank(ev.RiskLevel) >= model.RiskRank(model.RiskWarn) || ev.Kind == model.KindAlert {
		s.spark[slot].Alerts++
	}
	s.mu.Unlock()

	s.pendingMu.Lock()
	s.pending = append(s.pending, ev)
	if len(s.pending) > 400 {
		s.pending = s.pending[len(s.pending)-400:]
	}
	if snapshotChanged {
		s.dirtyMeta = true
	}
	s.pendingMu.Unlock()

	return ev
}

// SetSource updates status telemetry for a single watcher source.
func (s *Store) SetSource(st model.SourceStatus) {
	s.mu.Lock()
	s.sources[st.ID] = st
	s.mu.Unlock()
}

// DeleteSource removes a custom source status entry.
func (s *Store) DeleteSource(id string) {
	s.mu.Lock()
	delete(s.sources, id)
	s.mu.Unlock()
}

// DeleteSession removes a session (e.g., when a custom/remote watcher is deleted).
func (s *Store) DeleteSession(id string) {
	s.mu.Lock()
	delete(s.sessions, id)
	delete(s.sessionTokens, id)
	s.markMetaDirty()
	s.mu.Unlock()
}

// Sources returns all source health statuses sorted by custom flag then name.
func (s *Store) Sources() []model.SourceStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.SourceStatus, 0, len(s.sources))
	for _, st := range s.sources {
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Custom != out[j].Custom {
			return !out[i].Custom
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// SetProcesses replaces the latest native OS process radar snapshot.
func (s *Store) SetProcesses(list []model.ProcessInfo) {
	s.mu.Lock()
	s.processes = append([]model.ProcessInfo(nil), list...)
	s.mu.Unlock()
}

// Processes returns the latest OS process snapshot.
func (s *Store) Processes() []model.ProcessInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.ProcessInfo, len(s.processes))
	copy(out, s.processes)
	return out
}

// SetAgentResources replaces the latest per-agent CPU/RAM resource summary slice.
func (s *Store) SetAgentResources(list []model.AgentResourceSummary) {
	s.mu.Lock()
	s.agentResources = append([]model.AgentResourceSummary(nil), list...)
	s.mu.Unlock()
}

// AgentResources returns the latest per-agent CPU/RAM resource summaries.
func (s *Store) AgentResources() []model.AgentResourceSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.AgentResourceSummary, len(s.agentResources))
	copy(out, s.agentResources)
	return out
}

// TopCommands returns deduplicated executable commands sorted by frequency then recency.
func (s *Store) TopCommands(limit int) []model.CommandStat {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 {
		limit = 100
	}
	out := make([]model.CommandStat, 0, len(s.commands))
	for _, st := range s.commands {
		out = append(out, *st)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].LastSeen > out[j].LastSeen
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// Sessions returns all discovered agent sessions sorted by latest activity descending.
// When a triage manager is attached, HighestRisk and AlertCount reflect only OPEN findings.
func (s *Store) Sessions() []model.AgentSession {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sessionsLocked()
}

func (s *Store) sessionsLocked() []model.AgentSession {
	openMaxSec := make(map[string]model.RiskLevel)
	openHasOp := make(map[string]bool)
	openAlerts := make(map[string]int)
	if s.triageMgr != nil {
		for _, fe := range s.flaggedByID {
			if s.triageMgr.IsResolved(fe.findingID) {
				continue
			}
			if fe.domain == "operational" {
				openHasOp[fe.sessionID] = true
			} else {
				if model.RiskRank(fe.severity) > model.RiskRank(openMaxSec[fe.sessionID]) {
					openMaxSec[fe.sessionID] = fe.severity
				}
				if model.RiskRank(fe.severity) >= model.RiskRank(model.RiskHigh) {
					openAlerts[fe.sessionID] += fe.count
				}
			}
		}
	}

	now := time.Now()
	out := make([]model.AgentSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		cp := *sess
		if derivesStatus(cp.AgentType) && cp.Status == "active" && isStale(cp.LastActivity, now) {
			cp.Status = "idle"
		}
		if s.triageMgr != nil {
			if maxR, ok := openMaxSec[cp.ID]; ok && maxR != "" {
				cp.HighestRisk = maxR
			} else if openHasOp[cp.ID] {
				cp.HighestRisk = model.RiskWarn
			} else {
				cp.HighestRisk = model.RiskInfo
			}
			cp.AlertCount = openAlerts[cp.ID]
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].LastActivity > out[j].LastActivity
	})
	return out
}

// activeWindow is how recently a session must have logged something to be shown as active.
const activeWindow = 5 * time.Minute

// derivesStatus reports whether an agent's logs carry no live status of their own.
func derivesStatus(agentType string) bool {
	return agentType == "claude" || agentType == "codex"
}

func isStale(ts string, now time.Time) bool {
	t, err := time.Parse(time.RFC3339Nano, ts)
	return err == nil && now.Sub(t) > activeWindow
}

// Counts returns total event counts by kind.
func (s *Store) Counts() model.EventCounts {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.counts
}

// TotalStored returns how many events are currently held in the ring buffer.
func (s *Store) TotalStored() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.count
}

// Sparkline returns an ordered 60-second slice ending at the current second.
func (s *Store) Sparkline() []model.SparkBucket {
	s.mu.RLock()
	defer s.mu.RUnlock()
	nowSec := time.Now().Unix()
	out := make([]model.SparkBucket, SparkWindowSec)
	for i := 0; i < SparkWindowSec; i++ {
		ts := nowSec - int64(SparkWindowSec-1-i)
		slot := int(ts % SparkWindowSec)
		if slot < 0 {
			slot += SparkWindowSec
		}
		if s.spark[slot].Timestamp == ts {
			out[i] = s.spark[slot]
		} else {
			out[i] = model.SparkBucket{Timestamp: ts}
		}
	}
	return out
}

// Posture returns the live SecurityPosture telemetry snapshot.
func (s *Store) Posture() model.SecurityPosture {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.postureLocked()
}

func (s *Store) postureLocked() model.SecurityPosture {
	isResolved := func(id string) bool {
		return s.triageMgr != nil && id != "" && s.triageMgr.IsResolved(id)
	}

	var resolutions []model.TriageResolution
	if s.triageMgr != nil {
		resolutions = s.triageMgr.List()
	}

	sev := map[string]int{"critical": 0, "high": 0, "warn": 0}
	secSev := map[string]int{"critical": 0, "high": 0, "warn": 0}
	opTotal := 0
	if len(s.flaggedByID) > 0 {
		for _, fe := range s.flaggedByID {
			if isResolved(fe.findingID) {
				continue
			}
			sev[string(fe.severity)] += fe.count
			if fe.domain == "operational" {
				opTotal += fe.count
			} else {
				secSev[string(fe.severity)] += fe.count
			}
		}
	} else {
		for k, v := range s.alertsBySeverity {
			sev[k] = v
		}
		for k, v := range s.secAlertsBySev {
			secSev[k] = v
		}
		opTotal = s.opAlertsTotal
	}

	cat := make(map[string]int, len(s.alertsByCategory))
	for k, v := range s.alertsByCategory {
		cat[k] = v
	}

	openRedByType := make(map[string]int)
	var openSecretsTotal int64
	hits := make([]model.RedactionHit, 0, len(s.redactionHits))
	for i := len(s.redactionHits) - 1; i >= 0; i-- {
		h := s.redactionHits[i]
		if isResolved(h.FindingID) {
			continue
		}
		openRedByType[h.RuleType] += h.Count
		openSecretsTotal += int64(h.Count)
		hits = append(hits, h)
	}
	if len(s.redactionHits) == 0 && s.secretsTotal > 0 {
		openSecretsTotal = s.secretsTotal
		for k, v := range s.redactionByType {
			openRedByType[k] = v
		}
	}

	return model.SecurityPosture{
		ListeningPorts:           0,
		OutboundBlocked:          true,
		ReadOnlyMode:             true,
		CSPMode:                  "SHA-256 Strict",
		StyleHash:                s.styleHash,
		ScriptHash:               s.scriptHash,
		ZeroWinLoader:            s.zeroWinLoader,
		SecretsRedactedTotal:     openSecretsTotal,
		RedactionByType:          openRedByType,
		RedactionHits:            hits,
		DetectorCatalog:          security.DetectorCatalog(),
		AlertsBySeverity:         sev,
		SecurityAlertsBySeverity: secSev,
		OperationalAlertsTotal:   opTotal,
		AlertsByCategory:         cat,
		ResolvedCount:            len(resolutions),
		TriageResolutions:        resolutions,
		EngineVersion:            s.engineVersion,
		DemoMode:                 s.demoMode,
		DevToolsEnabled:          s.devToolsEnabled,
	}
}

// OpenFindings returns all unresolved security-rule and cleartext-secret findings,
// sorted critical -> high -> warn, newest first. Raw secrets are never included.
func (s *Store) OpenFindings() []model.OpenFinding {
	s.mu.RLock()
	defer s.mu.RUnlock()

	isResolved := func(id string) bool {
		return s.triageMgr != nil && id != "" && s.triageMgr.IsResolved(id)
	}

	out := make([]model.OpenFinding, 0, len(s.flaggedByID)+len(s.redactionHits))
	for _, fe := range s.flaggedByID {
		if fe.domain == "operational" || isResolved(fe.findingID) {
			continue
		}
		out = append(out, model.OpenFinding{
			FindingID:    fe.findingID,
			Kind:         "security_rule",
			Severity:     string(fe.severity),
			RuleID:       fe.ruleID,
			Title:        fe.title,
			Summary:      fe.summary,
			Advice:       fe.advice,
			AgentType:    fe.agentType,
			SessionID:    fe.sessionID,
			SessionTitle: fe.sessionTitle,
			SourcePath:   fe.sourcePath,
			SourceLine:   fe.sourceLine,
			Command:      fe.command,
			EventID:      fe.eventID,
			Timestamp:    fe.timestamp,
			Count:        fe.count,
		})
	}

	secretByID := make(map[string]*model.OpenFinding)
	for i := len(s.redactionHits) - 1; i >= 0; i-- {
		h := s.redactionHits[i]
		if isResolved(h.FindingID) {
			continue
		}
		if existing, ok := secretByID[h.FindingID]; ok {
			existing.Count += h.Count
			continue
		}
		of := &model.OpenFinding{
			FindingID:    h.FindingID,
			Kind:         "cleartext_secret",
			Severity:     string(model.RiskCritical),
			RuleID:       h.RuleType,
			Title:        "Cleartext " + h.Label + " detected in source log",
			Summary:      "Raw credential pattern matched inside the source file (masked in NullIris UI, still present on disk).",
			Advice:       "Store/rotate the credential in a password vault, scrub the raw value from the source line, then mark resolved.",
			AgentType:    h.AgentType,
			SessionID:    h.SessionID,
			SessionTitle: h.SessionTitle,
			SourcePath:   h.SourcePath,
			SourceLine:   h.SourceLine,
			EventID:      h.EventID,
			Timestamp:    h.Timestamp,
			Count:        h.Count,
		}
		secretByID[h.FindingID] = of
	}
	for _, of := range secretByID {
		out = append(out, *of)
	}

	sort.Slice(out, func(i, j int) bool {
		ri := model.RiskRank(model.RiskLevel(out[i].Severity))
		rj := model.RiskRank(model.RiskLevel(out[j].Severity))
		if ri != rj {
			return ri > rj
		}
		if out[i].Timestamp != out[j].Timestamp {
			return out[i].Timestamp > out[j].Timestamp
		}
		return out[i].FindingID < out[j].FindingID
	})
	return out
}

// SyncOpenFindings atomically writes open_findings.json if its content changed.
func (s *Store) SyncOpenFindings() error {
	s.mu.RLock()
	path := s.openFindingsPath
	prevHash := s.lastSnapshotHash
	s.mu.RUnlock()
	if path == "" {
		return nil
	}
	findings := s.OpenFindings()
	raw, err := json.Marshal(findings)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	hash := hex.EncodeToString(sum[:])
	if hash == prevHash {
		return nil
	}
	if err := triage.WriteOpenFindingsSnapshot(path, findings); err != nil {
		return err
	}
	s.mu.Lock()
	s.lastSnapshotHash = hash
	s.mu.Unlock()
	return nil
}

// GetEventByID fetches a single event by its monotonic ID.
func (s *Store) GetEventByID(id uint64) (model.Event, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := s.count - 1; i >= 0; i-- {
		idx := (s.head + i) % s.capacity
		if s.buf[idx].ID == id {
			ev := s.buf[idx]
			s.annotateTriageLocked(&ev)
			return ev, true
		}
	}
	return model.Event{}, false
}

func (s *Store) annotateTriageLocked(ev *model.Event) {
	if s.triageMgr == nil || ev.FindingID == "" {
		return
	}
	if res, ok := s.triageMgr.Get(ev.FindingID); ok {
		ev.TriageStatus = res.Status
		ev.TriageNote = res.Note
	}
}

// QueryEvents searches the ring buffer newest-first using the given filter.
// Event payloads returned in list queries are kept crisp (full body fetched via GetEventByID).
func (s *Store) QueryEvents(filter model.EventFilter, compactBody bool) []model.Event {
	s.mu.RLock()
	defer s.mu.RUnlock()

	limit := filter.Limit
	if limit <= 0 || limit > 1000 {
		limit = 250
	}
	kindSet := make(map[model.EventKind]bool, len(filter.Kinds))
	for _, k := range filter.Kinds {
		kindSet[k] = true
	}
	minRank := 0
	if filter.MinRisk != "" {
		minRank = model.RiskRank(filter.MinRisk)
	}

	var searchRe *regexp.Regexp
	searchLower := ""
	if filter.Search != "" {
		raw := strings.TrimSpace(filter.Search)
		if strings.HasPrefix(raw, "/") && strings.HasSuffix(raw, "/") && len(raw) > 2 {
			if re, err := regexp.Compile("(?i)" + raw[1:len(raw)-1]); err == nil {
				searchRe = re
			}
		} else {
			searchLower = strings.ToLower(raw)
		}
	}

	out := make([]model.Event, 0, minInt(limit, s.count))
	for i := s.count - 1; i >= 0 && len(out) < limit; i-- {
		idx := (s.head + i) % s.capacity
		ev := s.buf[idx]
		if filter.BeforeID > 0 && ev.ID >= filter.BeforeID {
			continue
		}
		if filter.SessionID != "" && ev.SessionID != filter.SessionID {
			continue
		}
		if filter.AgentType != "" && !strings.EqualFold(ev.AgentType, filter.AgentType) {
			continue
		}
		if len(kindSet) > 0 && !kindSet[ev.Kind] {
			continue
		}
		if filter.ExactRisk != "" && ev.RiskLevel != filter.ExactRisk {
			continue
		}
		if minRank > 0 && model.RiskRank(ev.RiskLevel) < minRank {
			continue
		}
		if filter.Domain != "" && !matchesDomain(ev.RiskRules, filter.Domain) {
			continue
		}
		if searchRe != nil {
			hay := ev.Title + "\n" + ev.Command + "\n" + ev.ToolName + "\n" + ev.Body + "\n" + ev.SessionTitle
			if !searchRe.MatchString(hay) {
				continue
			}
		} else if searchLower != "" {
			if !strings.Contains(strings.ToLower(ev.Title), searchLower) &&
				!strings.Contains(strings.ToLower(ev.Command), searchLower) &&
				!strings.Contains(strings.ToLower(ev.ToolName), searchLower) &&
				!strings.Contains(strings.ToLower(ev.SessionTitle), searchLower) &&
				!strings.Contains(strings.ToLower(ev.Body), searchLower) {
				continue
			}
		}
		s.annotateTriageLocked(&ev)
		if (filter.ExactRisk != "" || minRank > 0) && !filter.IncludeResolved && ev.TriageStatus != "" {
			continue
		}
		if compactBody && len(ev.Body) > 240 {
			ev.Body = security.ClipUTF8(ev.Body, 240) + "…"
			ev.BodyTruncated = true
		}
		if compactBody && len(ev.ArgsJSON) > 240 {
			ev.ArgsJSON = security.ClipUTF8(ev.ArgsJSON, 240) + "…"
		}
		out = append(out, ev)
	}
	return out
}

func (s *Store) markMetaDirty() {
	s.pendingMu.Lock()
	s.dirtyMeta = true
	s.pendingMu.Unlock()
}

func (s *Store) flushLoop() {
	ticker := time.NewTicker(120 * time.Millisecond)
	defer ticker.Stop()
	lastSpark := time.Now()
	lastTriageCheck := time.Now()
	for {
		select {
		case <-s.stopCh:
			return
		case now := <-ticker.C:
			triageChanged := false
			if now.Sub(lastTriageCheck) >= 1500*time.Millisecond {
				lastTriageCheck = now
				s.mu.RLock()
				tm := s.triageMgr
				s.mu.RUnlock()
				if tm != nil && tm.ReloadIfChanged() {
					triageChanged = true
					_ = s.SyncOpenFindings()
				}
			}

			s.pendingMu.Lock()
			hasEvents := len(s.pending) > 0
			hasMeta := s.dirtyMeta
			sparkDue := now.Sub(lastSpark) >= time.Second
			if !hasEvents && !hasMeta && !sparkDue && !triageChanged {
				s.pendingMu.Unlock()
				continue
			}
			var batch []model.Event
			if hasEvents {
				n := len(s.pending)
				if n > 50 {
					n = 50
				}
				batch = make([]model.Event, n)
				copy(batch, s.pending[:n])
				s.pending = append(s.pending[:0], s.pending[n:]...)
			}
			s.dirtyMeta = false
			s.pendingMu.Unlock()

			if hasEvents || hasMeta {
				_ = s.SyncOpenFindings()
			}

			// Compact bodies inside live push deltas so IPC stays ultra fast.
			for i := range batch {
				if len(batch[i].Body) > 240 {
					batch[i].Body = security.ClipUTF8(batch[i].Body, 240) + "…"
					batch[i].BodyTruncated = true
				}
				if len(batch[i].ArgsJSON) > 240 {
					batch[i].ArgsJSON = security.ClipUTF8(batch[i].ArgsJSON, 240) + "…"
				}
			}

			s.mu.RLock()
			cb := s.onDelta
			if cb == nil {
				s.mu.RUnlock()
				continue
			}
			delta := model.DeltaBatch{
				Events:      batch,
				Counts:      s.counts,
				Posture:     s.postureLocked(),
				TotalStored: s.count,
			}
			if hasMeta || hasEvents || triageChanged {
				delta.Sessions = s.sessionsLocked()
			}
			s.mu.RUnlock()

			if sparkDue {
				delta.Sparkline = s.Sparkline()
				lastSpark = now
			}
			cb(delta)
		}
	}
}

func shortSessionID(id string) string {
	if len(id) > 8 {
		return "Session " + id[:8]
	}
	return "Session " + id
}

func normalizeCommandKey(cmd string) string {
	cmd = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(cmd, "\r", " "), "\n", " "))
	if len(cmd) > 140 {
		return cmd[:140] + "…"
	}
	return cmd
}

func extractBinary(cmd string) string {
	s := strings.TrimSpace(cmd)
	if s == "" {
		return ""
	}
	if s[0] == '&' {
		s = strings.TrimSpace(s[1:])
	}
	if s == "" {
		return ""
	}
	if s[0] == '"' || s[0] == '\'' {
		q := s[0]
		if end := strings.IndexByte(s[1:], q); end >= 0 {
			tok := s[1 : 1+end]
			return baseName(tok)
		}
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return baseName(fields[0])
}

func baseName(p string) string {
	idx := strings.LastIndexAny(p, `\/`)
	if idx >= 0 && idx+1 < len(p) {
		return p[idx+1:]
	}
	return p
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func matchesDomain(rules []model.RiskMatch, domain string) bool {
	want := strings.ToLower(strings.TrimSpace(domain))
	for _, r := range rules {
		d := r.Domain
		if d == "" {
			d = "security"
		}
		if strings.ToLower(d) == want {
			return true
		}
	}
	return false
}

func hasSecurityRule(rules []model.RiskMatch) bool {
	for _, r := range rules {
		if r.Domain != "operational" {
			return true
		}
	}
	return false
}

func highestSecurityRisk(rules []model.RiskMatch) model.RiskLevel {
	best := model.RiskInfo
	for _, r := range rules {
		if r.Domain == "operational" {
			continue
		}
		if model.RiskRank(r.Severity) > model.RiskRank(best) {
			best = r.Severity
		}
	}
	return best
}

// Graph builds a deterministic blast-radius topology snapshot (zero tokens)
// connecting the local host core, agent runtimes, top sessions/subagents,
// executed binaries, and cleartext-secret provenance hits.
func (s *Store) Graph(maxSessions int) model.GraphSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if maxSessions <= 0 || maxSessions > 36 {
		maxSessions = 24
	}

	nodes := make([]model.GraphNode, 0, 64)
	edges := make([]model.GraphEdge, 0, 96)
	added := make(map[string]bool)
	addNode := func(n model.GraphNode) {
		if !added[n.ID] {
			added[n.ID] = true
			nodes = append(nodes, n)
		}
	}

	addNode(model.GraphNode{
		ID:        "host:local",
		Label:     "LOCAL HOST",
		Kind:      "host",
		Events:    s.counts.Total,
		RiskLevel: model.RiskInfo,
		Active:    true,
	})

	// Always include every Remote SSH and Custom watcher session so newly added VPS/custom
	// agents always appear in the Neural Constellation regardless of maxSessions.
	allSess := s.sessionsLocked()
	sort.Slice(allSess, func(i, j int) bool {
		ri, rj := model.RiskRank(allSess[i].HighestRisk), model.RiskRank(allSess[j].HighestRisk)
		if ri != rj {
			return ri > rj
		}
		if allSess[i].Status != allSess[j].Status {
			return allSess[i].Status == "active"
		}
		return allSess[i].LastActivity > allSess[j].LastActivity
	})
	var pinned, rest []model.AgentSession
	for _, sess := range allSess {
		if strings.HasPrefix(sess.ID, "remote-") || strings.HasPrefix(sess.ID, "custom-") {
			pinned = append(pinned, sess)
		} else {
			rest = append(rest, sess)
		}
	}
	sessList := append([]model.AgentSession(nil), pinned...)
	remain := maxSessions - len(sessList)
	if remain > 0 {
		if len(rest) > remain {
			rest = rest[:remain]
		}
		sessList = append(sessList, rest...)
	}

	// Track which sessions have unresolved secret provenance hits.
	secretSess := make(map[string]int)
	openSecretTotal := 0
	for _, h := range s.redactionHits {
		if s.triageMgr != nil && h.FindingID != "" && s.triageMgr.IsResolved(h.FindingID) {
			continue
		}
		secretSess[h.SessionID] += h.Count
		openSecretTotal += h.Count
	}

	// Runtime hubs (local agents) & dedicated Remote VPS orbital hubs (remote-*).
	rtEvents := make(map[string]int)
	rtTokens := make(map[string]int64)
	rtRisk := make(map[string]model.RiskLevel)
	type remoteHub struct {
		host   string
		agent  string
		events int
		tokens int64
		risk   model.RiskLevel
		active bool
	}
	vpsHubs := make(map[string]*remoteHub)
	sessIncluded := make(map[string]bool)

	for _, sess := range sessList {
		sessIncluded[sess.ID] = true
		if strings.HasPrefix(sess.ID, "remote-") {
			hKey := strings.TrimSpace(sess.Workspace)
			if hKey == "" {
				hKey = sess.ID
			}
			hub, ok := vpsHubs[hKey]
			if !ok {
				hub = &remoteHub{host: hKey, agent: sess.AgentType, risk: model.RiskInfo}
				vpsHubs[hKey] = hub
			}
			hub.events += sess.EventCount
			hub.tokens += sess.InputTokens + sess.OutputTokens
			if model.RiskRank(sess.HighestRisk) > model.RiskRank(hub.risk) {
				hub.risk = sess.HighestRisk
			}
			if sess.Status == "active" {
				hub.active = true
			}
			continue
		}
		rt := sess.AgentType
		if rt == "" {
			rt = "custom"
		}
		rtEvents[rt] += sess.EventCount
		rtTokens[rt] += sess.InputTokens + sess.OutputTokens
		if model.RiskRank(sess.HighestRisk) > model.RiskRank(rtRisk[rt]) {
			rtRisk[rt] = sess.HighestRisk
		}
	}

	for rt, evCnt := range rtEvents {
		rtID := "rt:" + rt
		addNode(model.GraphNode{
			ID:        rtID,
			Label:     strings.ToUpper(rt),
			Kind:      "runtime",
			AgentType: rt,
			Events:    evCnt,
			Tokens:    rtTokens[rt],
			RiskLevel: rtRisk[rt],
			Active:    true,
		})
		edgeKind := "exec"
		if model.RiskRank(rtRisk[rt]) >= model.RiskRank(model.RiskHigh) {
			edgeKind = "risk"
		}
		edges = append(edges, model.GraphEdge{
			Source: "host:local",
			Target: rtID,
			Kind:   edgeKind,
			Weight: evCnt,
		})
	}

	for hKey, hub := range vpsHubs {
		rID := "remote:" + hKey
		lbl := hKey
		if idx := strings.Index(lbl, "@"); idx >= 0 && idx+1 < len(lbl) {
			lbl = lbl[idx+1:]
		}
		if len(lbl) > 20 {
			lbl = lbl[:19] + "…"
		}
		addNode(model.GraphNode{
			ID:        rID,
			Label:     "VPS · " + lbl,
			Kind:      "remote_host",
			AgentType: hub.agent,
			Workspace: hKey,
			Events:    hub.events,
			Tokens:    hub.tokens,
			RiskLevel: hub.risk,
			Active:    hub.active,
		})
		edges = append(edges, model.GraphEdge{
			Source: "host:local",
			Target: rID,
			Kind:   "ssh",
			Weight: maxInt(1, hub.events),
		})
	}

	for _, sess := range sessList {
		sID := "sess:" + sess.ID
		hasSec := secretSess[sess.ID] > 0
		label := sess.Title
		if len(label) > 26 {
			label = label[:25] + "…"
		}
		addNode(model.GraphNode{
			ID:         sID,
			Label:      label,
			Kind:       "session",
			ParentID:   sess.ParentID,
			AgentType:  sess.AgentType,
			Workspace:  sess.Workspace,
			Events:     sess.EventCount,
			Tokens:     sess.InputTokens + sess.OutputTokens,
			RiskLevel:  sess.HighestRisk,
			Active:     sess.Status == "active",
			HasSecrets: hasSec,
		})

		src := "rt:" + sess.AgentType
		eKind := "exec"
		if strings.HasPrefix(sess.ID, "remote-") {
			hKey := strings.TrimSpace(sess.Workspace)
			if hKey == "" {
				hKey = sess.ID
			}
			src = "remote:" + hKey
			eKind = "ssh"
		} else if sess.ParentID != "" && sessIncluded[sess.ParentID] {
			src = "sess:" + sess.ParentID
			eKind = "parent"
		} else if sess.ThinkingCount > sess.ExecCount && sess.ThinkingCount > 0 {
			eKind = "thinking"
		}
		if hasSec {
			eKind = "secret"
		} else if model.RiskRank(sess.HighestRisk) >= model.RiskRank(model.RiskHigh) {
			eKind = "risk"
		}
		edges = append(edges, model.GraphEdge{
			Source: src,
			Target: sID,
			Kind:   eKind,
			Weight: maxInt(1, sess.EventCount),
		})
	}

	// Add top 10 executed binary asset nodes linked to the last agent runtime that ran them.
	cmdList := make([]*model.CommandStat, 0, len(s.commands))
	for _, st := range s.commands {
		if st.Binary != "" {
			cmdList = append(cmdList, st)
		}
	}
	binCounts := make(map[string]int)
	binRisk := make(map[string]model.RiskLevel)
	binAgent := make(map[string]string)
	for _, c := range cmdList {
		b := strings.ToLower(c.Binary)
		binCounts[b] += c.Count
		if model.RiskRank(c.HighestRisk) > model.RiskRank(binRisk[b]) {
			binRisk[b] = c.HighestRisk
		}
		if c.LastAgent != "" {
			binAgent[b] = c.LastAgent
		}
	}
	type binItem struct {
		name  string
		count int
	}
	var bins []binItem
	for k, v := range binCounts {
		bins = append(bins, binItem{name: k, count: v})
	}
	sort.Slice(bins, func(i, j int) bool { return bins[i].count > bins[j].count })
	if len(bins) > 10 {
		bins = bins[:10]
	}
	for _, b := range bins {
		aID := "asset:" + b.name
		r := binRisk[b.name]
		if r == "" {
			r = model.RiskInfo
		}
		addNode(model.GraphNode{
			ID:        aID,
			Label:     b.name,
			Kind:      "asset",
			AgentType: binAgent[b.name],
			Events:    b.count,
			RiskLevel: r,
		})
		rtID := "rt:" + binAgent[b.name]
		if added[rtID] {
			ek := "exec"
			if model.RiskRank(r) >= model.RiskRank(model.RiskHigh) {
				ek = "risk"
			}
			edges = append(edges, model.GraphEdge{
				Source: rtID,
				Target: aID,
				Kind:   ek,
				Weight: b.count,
			})
		}
	}

	// Secret shield satellite node if unresolved cleartext hits exist.
	if openSecretTotal > 0 {
		addNode(model.GraphNode{
			ID:         "secret:shield",
			Label:      "CLEARTEXT LEAKS",
			Kind:       "secret",
			Events:     openSecretTotal,
			RiskLevel:  model.RiskHigh,
			HasSecrets: true,
		})
		seenSecSess := make(map[string]bool)
		for _, h := range s.redactionHits {
			if s.triageMgr != nil && h.FindingID != "" && s.triageMgr.IsResolved(h.FindingID) {
				continue
			}
			if seenSecSess[h.SessionID] {
				continue
			}
			seenSecSess[h.SessionID] = true
			if added["sess:"+h.SessionID] {
				edges = append(edges, model.GraphEdge{
					Source: "sess:" + h.SessionID,
					Target: "secret:shield",
					Kind:   "secret",
					Weight: 1,
				})
			}
		}
	}

	return model.GraphSnapshot{Nodes: nodes, Edges: edges}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
