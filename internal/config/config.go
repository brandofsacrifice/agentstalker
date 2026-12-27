package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// CustomSource defines a user-registered local log or JSONL watcher.
type CustomSource struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	AgentType string `json:"agent_type"`
	Path      string `json:"path"`
	Enabled   bool   `json:"enabled"`
}

// WatchRule defines a user-created local regex trigger (zero tokens).
type WatchRule struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Pattern  string `json:"pattern"`
	Severity string `json:"severity"` // warn | high | critical
	Enabled  bool   `json:"enabled"`
}

// RemoteSource defines a pull-only, read-only remote log stream via the OS ssh binary.
// No SSH private keys or passwords are ever stored inside AgentStalker.
type RemoteSource struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	AgentType string `json:"agent_type"`
	Host      string `json:"host"`   // user@host or ~/.ssh/config alias
	Port      int    `json:"port,omitempty"`
	Mode      string `json:"mode"`   // "file" | "journald" | "forced"
	Target    string `json:"target"` // remote log path or systemd unit (ignored for "forced")
	Enabled   bool   `json:"enabled"`
}

// Config stores persistent local preferences for AgentStalker.
type Config struct {
	CustomSources []CustomSource `json:"custom_sources"`
	RemoteSources []RemoteSource `json:"remote_sources,omitempty"`
	WatchRules    []WatchRule    `json:"watch_rules"`
}

// Manager provides thread-safe read/write access to %APPDATA%\AgentStalker\config.json.
type Manager struct {
	mu   sync.RWMutex
	path string
	cfg  Config
}

var (
	devicePathRe    = regexp.MustCompile(`(?i)^\\\\\.\\|^\\\\\?\\`)
	safeIDRe        = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)
	sshHostRe       = regexp.MustCompile(`^[a-zA-Z0-9._@:-]{1,128}$`)
	journaldUnitRe  = regexp.MustCompile(`^[a-zA-Z0-9_.@-]{1,96}$`)
	remoteFilePathRe = regexp.MustCompile(`^[a-zA-Z0-9_./~-]{1,256}$`)
)

// ValidateSSHHost verifies host/alias syntax and prevents SSH option injection (leading '-').
func ValidateSSHHost(raw string) (string, error) {
	h := strings.TrimSpace(raw)
	if h == "" {
		return "", errors.New("SSH host is required")
	}
	if strings.HasPrefix(h, "-") {
		return "", errors.New("SSH host cannot start with '-'")
	}
	if !sshHostRe.MatchString(h) {
		return "", errors.New("SSH host contains unsupported characters")
	}
	return h, nil
}

// ValidateRemoteMode ensures mode is one of file, journald, or forced.
func ValidateRemoteMode(raw string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(raw))
	if m == "" {
		m = "file"
	}
	switch m {
	case "file", "journald", "forced":
		return m, nil
	default:
		return "", errors.New("remote mode must be one of: file, journald, forced")
	}
}

// ValidateRemoteTarget strictly allow-lists remote paths or systemd unit names.
func ValidateRemoteTarget(mode, raw string) (string, error) {
	t := strings.TrimSpace(raw)
	switch mode {
	case "forced":
		return "", nil
	case "journald":
		if t == "" {
			return "", errors.New("systemd unit name is required for journald mode")
		}
		if strings.HasPrefix(t, "-") || !journaldUnitRe.MatchString(t) {
			return "", errors.New("invalid systemd unit name")
		}
		return t, nil
	case "file":
		if t == "" {
			return "", errors.New("remote file path is required for file mode")
		}
		if strings.HasPrefix(t, "-") || !remoteFilePathRe.MatchString(t) {
			return "", errors.New("remote path contains unsupported characters")
		}
		if strings.Contains(t, "..") {
			return "", errors.New("remote path cannot contain '..'")
		}
		if strings.Contains(t, "~") && !strings.HasPrefix(t, "~/") {
			return "", errors.New("'~' is only permitted as a leading '~/...' prefix")
		}
		return t, nil
	default:
		return "", errors.New("unsupported remote mode")
	}
}

// DefaultPath returns %APPDATA%\AgentStalker\config.json (or OS user config dir equivalent).
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "AgentStalker", "config.json"), nil
}

// Load initializes a config manager from path (creating empty defaults if absent).
func Load(path string) (*Manager, error) {
	m := &Manager{path: path}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return m, nil
		}
		return nil, err
	}
	// Limit config size to prevent accidental huge file parse.
	if len(data) > 2*1024*1024 {
		return nil, errors.New("config file exceeds 2 MB limit")
	}
	var parsed Config
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, err
	}
	m.cfg = parsed
	return m, nil
}

// ValidatePath rejects empty, device, or malformed local paths and returns a cleaned absolute path.
func ValidatePath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", errors.New("path cannot be empty")
	}
	if strings.ContainsRune(p, 0) {
		return "", errors.New("path contains null byte")
	}
	if devicePathRe.MatchString(p) {
		return "", errors.New("Windows device paths are not permitted")
	}
	if strings.HasPrefix(p, "~") {
		if home, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
	}
	// Preserve glob suffix if user supplied one (e.g. C:\Logs\*.jsonl).
	if strings.ContainsAny(p, "*?[") {
		dir := filepath.Dir(p)
		pattern := filepath.Base(p)
		absDir, err := filepath.Abs(dir)
		if err != nil {
			return "", err
		}
		return filepath.Join(filepath.Clean(absDir), pattern), nil
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

// CustomSources returns a copy of all registered custom sources.
func (m *Manager) CustomSources() []CustomSource {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]CustomSource, len(m.cfg.CustomSources))
	copy(out, m.cfg.CustomSources)
	return out
}

// AddCustomSource validates and persists a new custom watcher source.
func (m *Manager) AddCustomSource(name, agentType, rawPath string) (CustomSource, error) {
	cleanName := strings.TrimSpace(name)
	if cleanName == "" {
		return CustomSource{}, errors.New("source name is required")
	}
	if len(cleanName) > 64 {
		cleanName = cleanName[:64]
	}
	cleanPath, err := ValidatePath(rawPath)
	if err != nil {
		return CustomSource{}, err
	}
	if agentType == "" {
		agentType = "custom"
	}
	id := "custom-" + strings.ToLower(strings.Trim(safeIDRe.ReplaceAllString(cleanName, "-"), "-"))
	if id == "custom-" {
		id = "custom-source"
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.cfg.CustomSources {
		if strings.EqualFold(existing.Path, cleanPath) {
			return CustomSource{}, errors.New("a watcher for that path already exists")
		}
	}
	// Ensure unique ID.
	baseID := id
	for i := 2; ; i++ {
		dup := false
		for _, existing := range m.cfg.CustomSources {
			if existing.ID == id {
				dup = true
				break
			}
		}
		if !dup {
			break
		}
		id = baseID + "-" + string(rune('0'+(i%10)))
		if i > 10 {
			id = baseID + "-x"
			break
		}
	}
	src := CustomSource{
		ID:        id,
		Name:      cleanName,
		AgentType: strings.ToLower(strings.TrimSpace(agentType)),
		Path:      cleanPath,
		Enabled:   true,
	}
	m.cfg.CustomSources = append(m.cfg.CustomSources, src)
	if err := m.saveLocked(); err != nil {
		m.cfg.CustomSources = m.cfg.CustomSources[:len(m.cfg.CustomSources)-1]
		return CustomSource{}, err
	}
	return src, nil
}

// RemoveCustomSource deletes a custom source by ID.
func (m *Manager) RemoveCustomSource(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := -1
	for i, s := range m.cfg.CustomSources {
		if s.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return errors.New("source not found")
	}
	prev := append([]CustomSource(nil), m.cfg.CustomSources...)
	m.cfg.CustomSources = append(m.cfg.CustomSources[:idx], m.cfg.CustomSources[idx+1:]...)
	if err := m.saveLocked(); err != nil {
		m.cfg.CustomSources = prev
		return err
	}
	return nil
}

// RemoteSources returns a copy of all registered pull-only Remote SSH sources.
func (m *Manager) RemoteSources() []RemoteSource {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]RemoteSource, len(m.cfg.RemoteSources))
	copy(out, m.cfg.RemoteSources)
	return out
}

// AddRemoteSource validates and persists a new pull-only Remote SSH log watcher.
func (m *Manager) AddRemoteSource(name, agentType, rawHost string, port int, rawMode, rawTarget string) (RemoteSource, error) {
	cleanName := strings.TrimSpace(name)
	if cleanName == "" {
		return RemoteSource{}, errors.New("source name is required")
	}
	if len(cleanName) > 64 {
		cleanName = cleanName[:64]
	}
	host, err := ValidateSSHHost(rawHost)
	if err != nil {
		return RemoteSource{}, err
	}
	if port < 0 || port > 65535 {
		return RemoteSource{}, errors.New("SSH port must be between 1 and 65535")
	}
	mode, err := ValidateRemoteMode(rawMode)
	if err != nil {
		return RemoteSource{}, err
	}
	target, err := ValidateRemoteTarget(mode, rawTarget)
	if err != nil {
		return RemoteSource{}, err
	}
	ag := strings.ToLower(strings.TrimSpace(agentType))
	if ag == "" {
		ag = "remote"
	}
	id := "remote-" + strings.ToLower(strings.Trim(safeIDRe.ReplaceAllString(cleanName, "-"), "-"))
	if id == "remote-" {
		id = "remote-ssh"
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.cfg.RemoteSources {
		if strings.EqualFold(existing.Host, host) && existing.Mode == mode && existing.Target == target && existing.Port == port {
			return RemoteSource{}, errors.New("a remote SSH watcher for that host and target already exists")
		}
	}
	baseID := id
	for i := 2; ; i++ {
		dup := false
		for _, existing := range m.cfg.RemoteSources {
			if existing.ID == id {
				dup = true
				break
			}
		}
		if !dup {
			break
		}
		id = baseID + "-" + string(rune('0'+(i%10)))
		if i > 10 {
			id = baseID + "-x"
			break
		}
	}
	src := RemoteSource{
		ID:        id,
		Name:      cleanName,
		AgentType: ag,
		Host:      host,
		Port:      port,
		Mode:      mode,
		Target:    target,
		Enabled:   true,
	}
	m.cfg.RemoteSources = append(m.cfg.RemoteSources, src)
	if err := m.saveLocked(); err != nil {
		m.cfg.RemoteSources = m.cfg.RemoteSources[:len(m.cfg.RemoteSources)-1]
		return RemoteSource{}, err
	}
	return src, nil
}

// RemoveRemoteSource deletes a remote SSH source by ID.
func (m *Manager) RemoveRemoteSource(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := -1
	for i, s := range m.cfg.RemoteSources {
		if s.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return errors.New("remote source not found")
	}
	prev := append([]RemoteSource(nil), m.cfg.RemoteSources...)
	m.cfg.RemoteSources = append(m.cfg.RemoteSources[:idx], m.cfg.RemoteSources[idx+1:]...)
	if err := m.saveLocked(); err != nil {
		m.cfg.RemoteSources = prev
		return err
	}
	return nil
}

// WatchRules returns a copy of all registered custom watchdog rules.
func (m *Manager) WatchRules() []WatchRule {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]WatchRule, len(m.cfg.WatchRules))
	copy(out, m.cfg.WatchRules)
	return out
}

// AddWatchRule validates and persists a new local watchdog regex trigger rule.
func (m *Manager) AddWatchRule(name, pattern, severity string) (WatchRule, error) {
	cleanName := strings.TrimSpace(name)
	if cleanName == "" {
		return WatchRule{}, errors.New("rule name is required")
	}
	if len(cleanName) > 64 {
		cleanName = cleanName[:64]
	}
	cleanPat := strings.TrimSpace(pattern)
	if cleanPat == "" {
		return WatchRule{}, errors.New("regex pattern is required")
	}
	if _, err := regexp.Compile("(?i)" + cleanPat); err != nil {
		return WatchRule{}, errors.New("invalid regex: " + err.Error())
	}
	sev := strings.ToLower(strings.TrimSpace(severity))
	if sev != "warn" && sev != "high" && sev != "critical" {
		sev = "high"
	}
	id := "WATCH-" + strings.ToUpper(strings.Trim(safeIDRe.ReplaceAllString(cleanName, "_"), "_"))
	if len(id) > 18 {
		id = id[:18]
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := WatchRule{
		ID:       id,
		Name:     cleanName,
		Pattern:  cleanPat,
		Severity: sev,
		Enabled:  true,
	}
	m.cfg.WatchRules = append(m.cfg.WatchRules, r)
	if err := m.saveLocked(); err != nil {
		m.cfg.WatchRules = m.cfg.WatchRules[:len(m.cfg.WatchRules)-1]
		return WatchRule{}, err
	}
	return r, nil
}

// RemoveWatchRule deletes a custom watchdog rule by ID.
func (m *Manager) RemoveWatchRule(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := -1
	for i, r := range m.cfg.WatchRules {
		if r.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return errors.New("watch rule not found")
	}
	prev := append([]WatchRule(nil), m.cfg.WatchRules...)
	m.cfg.WatchRules = append(m.cfg.WatchRules[:idx], m.cfg.WatchRules[idx+1:]...)
	if err := m.saveLocked(); err != nil {
		m.cfg.WatchRules = prev
		return err
	}
	return nil
}

func (m *Manager) saveLocked() error {
	if m.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(m.cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}
