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

// Config stores persistent local preferences for AgentStalker.
type Config struct {
	CustomSources []CustomSource `json:"custom_sources"`
}

// Manager provides thread-safe read/write access to %APPDATA%\AgentStalker\config.json.
type Manager struct {
	mu   sync.RWMutex
	path string
	cfg  Config
}

var (
	devicePathRe = regexp.MustCompile(`(?i)^\\\\\.\\|^\\\\\?\\`)
	safeIDRe     = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)
)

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
