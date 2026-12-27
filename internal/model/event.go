package model

// EventKind categorizes a normalized surveillance event emitted by an agent adapter.
type EventKind string

const (
	KindAction   EventKind = "ACTION"
	KindExec     EventKind = "EXEC"
	KindThinking EventKind = "THINKING"
	KindLog      EventKind = "LOG"
	KindResponse EventKind = "RESPONSE"
	KindAlert    EventKind = "ALERT"
	KindSystem   EventKind = "SYSTEM"
)

// RiskLevel indicates deterministic security severity assigned to an event.
type RiskLevel string

const (
	RiskInfo     RiskLevel = "info"
	RiskWarn     RiskLevel = "warn"
	RiskHigh     RiskLevel = "high"
	RiskCritical RiskLevel = "critical"
)

// RiskRank converts a RiskLevel to an ordered integer for comparison.
func RiskRank(r RiskLevel) int {
	switch r {
	case RiskCritical:
		return 3
	case RiskHigh:
		return 2
	case RiskWarn:
		return 1
	default:
		return 0
	}
}

// RiskMatch describes a single deterministic rule hit on an event.
type RiskMatch struct {
	RuleID      string    `json:"rule_id"`
	Category    string    `json:"category"`
	Domain      string    `json:"domain"`     // "security" | "operational"
	Confidence  string    `json:"confidence"` // "high" | "medium" | "low"
	Severity    RiskLevel `json:"severity"`
	Title       string    `json:"title"`
	Summary     string    `json:"summary"`
	Description string    `json:"description"`
	Advice      string    `json:"advice,omitempty"`
	Evidence    string    `json:"evidence,omitempty"`
}

// DetectorInfo describes one armed secret-redaction detector (zero raw values).
type DetectorInfo struct {
	Type        string `json:"type"`
	Label       string `json:"label"`
	Description string `json:"description"`
}

// RedactionHit records provenance metadata when a secret pattern was masked in memory.
// Raw secret values are NEVER stored.
type RedactionHit struct {
	EventID      uint64 `json:"event_id"`
	Timestamp    string `json:"timestamp"`
	RuleType     string `json:"rule_type"`
	Label        string `json:"label"`
	AgentType    string `json:"agent_type"`
	SessionID    string `json:"session_id"`
	SessionTitle string `json:"session_title,omitempty"`
	SourcePath   string `json:"source_path,omitempty"`
	SourceLine   int    `json:"source_line,omitempty"`
	FindingID    string `json:"finding_id,omitempty"`
	TriageStatus string `json:"triage_status,omitempty"`
	Count        int    `json:"count"`
	IsSynthetic  bool   `json:"is_synthetic,omitempty"`
}

// TriageResolution persists a user or agent disposition for a finding (zero raw secrets).
type TriageResolution struct {
	FindingID    string `json:"finding_id"`
	Status       string `json:"status"` // "resolved" | "false_positive" | "accepted_risk"
	Note         string `json:"note,omitempty"`
	ResolvedBy   string `json:"resolved_by,omitempty"`
	ResolvedAt   string `json:"resolved_at"`
	RuleID       string `json:"rule_id,omitempty"`
	Title        string `json:"title,omitempty"`
	Severity     string `json:"severity,omitempty"`
	SessionID    string `json:"session_id,omitempty"`
	SessionTitle string `json:"session_title,omitempty"`
	SourcePath   string `json:"source_path,omitempty"`
	SourceLine   int    `json:"source_line,omitempty"`
}

// OpenFinding represents one unresolved security rule or cleartext-secret finding
// exported to open_findings.json for the agentstalker-triage companion skill.
type OpenFinding struct {
	FindingID    string `json:"finding_id"`
	Kind         string `json:"kind"` // "security_rule" | "cleartext_secret"
	Severity     string `json:"severity"`
	RuleID       string `json:"rule_id"`
	Title        string `json:"title"`
	Summary      string `json:"summary,omitempty"`
	Advice       string `json:"advice,omitempty"`
	AgentType    string `json:"agent_type"`
	SessionID    string `json:"session_id"`
	SessionTitle string `json:"session_title,omitempty"`
	SourcePath   string `json:"source_path,omitempty"`
	SourceLine   int    `json:"source_line,omitempty"`
	Command      string `json:"command,omitempty"`
	EventID      uint64 `json:"event_id"`
	Timestamp    string `json:"timestamp"`
	Count        int    `json:"count"`
}

// Event is the single unified, redacted telemetry record stored in the ring buffer.
type Event struct {
	ID              uint64      `json:"id"`
	Timestamp       string      `json:"timestamp"`
	AgentType       string      `json:"agent_type"`
	SessionID       string      `json:"session_id"`
	ParentSessionID string      `json:"parent_session_id,omitempty"`
	SessionTitle    string      `json:"session_title,omitempty"`
	Workspace       string      `json:"workspace,omitempty"`
	StepIndex       int         `json:"step_index,omitempty"`
	Kind            EventKind   `json:"kind"`
	Title           string      `json:"title"`
	ToolName        string      `json:"tool_name,omitempty"`
	Command         string      `json:"command,omitempty"`
	ArgsJSON        string      `json:"args_json,omitempty"`
	Body            string      `json:"body,omitempty"`
	BodyTruncated   bool        `json:"body_truncated,omitempty"`
	ExitCode        *int        `json:"exit_code,omitempty"`
	Model           string      `json:"model,omitempty"`
	InputTokens     int64       `json:"input_tokens,omitempty"`
	CacheReadTokens int64       `json:"cache_read_tokens,omitempty"`
	OutputTokens    int64       `json:"output_tokens,omitempty"`
	RiskLevel       RiskLevel   `json:"risk_level"`
	RiskRules       []RiskMatch `json:"risk_rules,omitempty"`
	RedactedCount   int         `json:"redacted_count,omitempty"`
	RedactedTypes   []string    `json:"redacted_types,omitempty"`
	RedactedFixture bool        `json:"redacted_fixture,omitempty"`
	SourcePath      string      `json:"source_path,omitempty"`
	SourceLine      int         `json:"source_line,omitempty"`
	FindingID       string      `json:"finding_id,omitempty"`
	TriageStatus    string      `json:"triage_status,omitempty"`
	TriageNote      string      `json:"triage_note,omitempty"`
}

// AgentSession represents a discovered local agent conversation or daemon stream.
type AgentSession struct {
	ID              string    `json:"id"`
	ParentID        string    `json:"parent_id,omitempty"`
	NestingDepth    int       `json:"nesting_depth"`
	AgentType       string    `json:"agent_type"`
	Title           string    `json:"title"`
	Workspace       string    `json:"workspace,omitempty"`
	Status          string    `json:"status"` // active | idle | error
	LastActivity    string    `json:"last_activity"`
	EventCount      int       `json:"event_count"`
	ActionCount     int       `json:"action_count"`
	ExecCount       int       `json:"exec_count"`
	ThinkingCount   int       `json:"thinking_count"`
	AlertCount      int       `json:"alert_count"`
	HighestRisk     RiskLevel `json:"highest_risk"`
	InputTokens     int64     `json:"input_tokens"`
	CacheReadTokens int64     `json:"cache_read_tokens"`
	OutputTokens    int64     `json:"output_tokens"`
	SourcePath      string    `json:"source_path,omitempty"`
}

// ProcessInfo represents a live OS process detected via native APIs (zero shell).
type ProcessInfo struct {
	PID          uint32  `json:"pid"`
	PPID         uint32  `json:"ppid"`
	Name         string  `json:"name"`
	AgentFamily  string  `json:"agent_family"`
	Category     string  `json:"category"` // agent_runtime | shell | interpreter | network | tool
	MemoryMB     float64 `json:"memory_mb"`
	CPUPercent   float64 `json:"cpu_percent"`
	Threads      uint32  `json:"threads"`
	ExePath      string  `json:"exe_path,omitempty"`
	FirstSeen    string  `json:"first_seen"`
	IsNew        bool    `json:"is_new"`
	IsAgent      bool    `json:"is_agent"`
	CanTerminate bool    `json:"can_terminate"`
}

// ResourceSample captures one 2s poll point of CPU and RAM for an agent family.
type ResourceSample struct {
	TS    int64   `json:"ts"`
	CPU   float64 `json:"cpu"`
	RAMMB float64 `json:"ram_mb"`
}

// AgentResourceSummary aggregates live resource usage across all processes belonging to one agent family.
type AgentResourceSummary struct {
	Family       string           `json:"family"`
	ProcessCount int              `json:"process_count"`
	Threads      int              `json:"threads"`
	CPUPercent   float64          `json:"cpu_percent"`
	MemoryMB     float64          `json:"memory_mb"`
	PeakMemoryMB float64          `json:"peak_memory_mb"`
	History      []ResourceSample `json:"history"`
}

// CommandStat tracks deduplicated executable / command invocations across agents.
type CommandStat struct {
	Command     string    `json:"command"`
	Binary      string    `json:"binary"`
	Count       int       `json:"count"`
	LastSeen    string    `json:"last_seen"`
	LastAgent   string    `json:"last_agent"`
	LastSession string    `json:"last_session"`
	HighestRisk RiskLevel `json:"highest_risk"`
	ErrorCount  int       `json:"error_count"`
}

// SourceStatus reports live health for a built-in or custom watcher source.
type SourceStatus struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	AgentType     string `json:"agent_type"`
	Path          string `json:"path"`
	Enabled       bool   `json:"enabled"`
	Status        string `json:"status"` // watching | idle | missing | error
	FilesTracked  int    `json:"files_tracked"`
	BytesRead     int64  `json:"bytes_read"`
	EventsEmitted int64  `json:"events_emitted"`
	LastError     string `json:"last_error,omitempty"`
	Custom        bool   `json:"custom"`
}

// SparkBucket holds 1 second of live activity telemetry for the HUD heartbeat chart.
type SparkBucket struct {
	Timestamp int64 `json:"ts"`
	Actions   int   `json:"actions"`
	Thinking  int   `json:"thinking"`
	Alerts    int   `json:"alerts"`
}

// SecurityPosture exposes live self-audit guarantees to the UI.
type SecurityPosture struct {
	ListeningPorts           int                `json:"listening_ports"`
	OutboundBlocked          bool               `json:"outbound_blocked"`
	ReadOnlyMode             bool               `json:"read_only_mode"`
	CSPMode                  string             `json:"csp_mode"`
	StyleHash                string             `json:"style_hash,omitempty"`
	ScriptHash               string             `json:"script_hash,omitempty"`
	ZeroWinLoader            bool               `json:"zero_win_loader"`
	SecretsRedactedTotal     int64              `json:"secrets_redacted_total"`
	RedactionByType          map[string]int     `json:"redaction_by_type"`
	RedactionHits            []RedactionHit     `json:"redaction_hits,omitempty"`
	DetectorCatalog          []DetectorInfo     `json:"detector_catalog,omitempty"`
	AlertsBySeverity         map[string]int     `json:"alerts_by_severity"`
	SecurityAlertsBySeverity map[string]int     `json:"security_alerts_by_severity"`
	OperationalAlertsTotal   int                `json:"operational_alerts_total"`
	AlertsByCategory         map[string]int     `json:"alerts_by_category"`
	ResolvedCount            int                `json:"resolved_count"`
	TriageResolutions        []TriageResolution `json:"triage_resolutions,omitempty"`
	EngineVersion            string             `json:"engine_version"`
	DemoMode                 bool               `json:"demo_mode"`
	DevToolsEnabled          bool               `json:"dev_tools_enabled"`
}

// EventFilter specifies query parameters for ring-buffer searches.
type EventFilter struct {
	SessionID       string      `json:"session_id,omitempty"`
	AgentType       string      `json:"agent_type,omitempty"`
	Kinds           []EventKind `json:"kinds,omitempty"`
	MinRisk         RiskLevel   `json:"min_risk,omitempty"`
	ExactRisk       RiskLevel   `json:"exact_risk,omitempty"`
	Domain          string      `json:"domain,omitempty"` // "security" | "operational" | ""
	Search          string      `json:"search,omitempty"`
	IncludeResolved bool        `json:"include_resolved,omitempty"`
	Limit           int         `json:"limit,omitempty"`
	BeforeID        uint64      `json:"before_id,omitempty"`
}

// EventCounts summarizes event counts by kind for filter pill badges.
type EventCounts struct {
	Total    int `json:"total"`
	Actions  int `json:"actions"`
	Exec     int `json:"exec"`
	Thinking int `json:"thinking"`
	Logs     int `json:"logs"`
	Response int `json:"response"`
	Alerts   int `json:"alerts"`
	System   int `json:"system"`
}

// DeltaBatch is pushed over WebView2 IPC every 120ms when new events arrive.
type DeltaBatch struct {
	Events      []Event         `json:"events"`
	Sessions    []AgentSession  `json:"sessions,omitempty"`
	Counts      EventCounts     `json:"counts"`
	Sparkline   []SparkBucket   `json:"sparkline,omitempty"`
	Posture     SecurityPosture `json:"posture"`
	TotalStored int             `json:"total_stored"`
}

// GraphNode represents a node in the Live Neural Constellation map.
type GraphNode struct {
	ID         string    `json:"id"`
	Label      string    `json:"label"`
	Kind       string    `json:"kind"` // host | runtime | session | asset | secret
	ParentID   string    `json:"parent_id,omitempty"`
	AgentType  string    `json:"agent_type,omitempty"`
	Workspace  string    `json:"workspace,omitempty"`
	Events     int       `json:"events"`
	Tokens     int64     `json:"tokens"`
	RiskLevel  RiskLevel `json:"risk_level"`
	Active     bool      `json:"active"`
	HasSecrets bool      `json:"has_secrets,omitempty"`
}

// GraphEdge connects two nodes in the Neural Constellation blast-radius graph.
type GraphEdge struct {
	Source string `json:"source"`
	Target string `json:"target"`
	Kind   string `json:"kind"` // parent | exec | thinking | risk | secret
	Weight int    `json:"weight"`
}

// GraphSnapshot is the deterministic topology payload for the Neural Constellation canvas.
type GraphSnapshot struct {
	Nodes []GraphNode `json:"nodes"`
	Edges []GraphEdge `json:"edges"`
}
