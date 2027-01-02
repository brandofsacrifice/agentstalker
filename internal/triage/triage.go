package triage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/brandofsacrifice/nulliris/internal/model"
)

const (
	StatusResolved      = "resolved"
	StatusFalsePositive = "false_positive"
	StatusAcceptedRisk  = "accepted_risk"
)

type triageFile struct {
	UpdatedAt   string                   `json:"updated_at"`
	Resolutions []model.TriageResolution `json:"resolutions"`
}

type openFindingsFile struct {
	GeneratedAt string              `json:"generated_at"`
	OpenCount   int                 `json:"open_count"`
	Findings    []model.OpenFinding `json:"findings"`
}

// DefaultPath returns %APPDATA%\NullIris\triage.json (or OS user config dir equivalent).
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "NullIris", "triage.json"), nil
}

// OpenFindingsPath returns %APPDATA%\NullIris\open_findings.json.
func OpenFindingsPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "NullIris", "open_findings.json"), nil
}

// NormalizeStatus validates and normalizes a triage disposition status string.
func NormalizeStatus(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", StatusResolved:
		return StatusResolved, nil
	case StatusFalsePositive:
		return StatusFalsePositive, nil
	case StatusAcceptedRisk:
		return StatusAcceptedRisk, nil
	default:
		return "", errors.New("status must be one of: resolved, false_positive, accepted_risk")
	}
}

// RuleFindingID returns a stable, deterministic finding ID for a security/operational rule hit.
// The whole text is hashed: with a prefix, dismissing one "cd <long path> && ..." command would
// silently dismiss every later command that starts the same way.
func RuleFindingID(ruleID, sessionID, cmdOrTitle string) string {
	norm := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(cmdOrTitle, "\r", " "), "\n", " "))
	sum := sha256.Sum256([]byte("RULE|" + ruleID + "|" + sessionID + "|" + norm))
	return "NI-" + strings.ToUpper(hex.EncodeToString(sum[:4]))
}

// SecretFindingID returns a stable, deterministic finding ID for a redacted secret hit.
func SecretFindingID(ruleType, sessionID, sourcePath string, sourceLine int) string {
	cleanPath := strings.ToLower(filepath.Clean(sourcePath))
	sum := sha256.Sum256([]byte("SECRET|" + ruleType + "|" + sessionID + "|" + cleanPath + "|" + strconv.Itoa(sourceLine)))
	return "NI-" + strings.ToUpper(hex.EncodeToString(sum[:4]))
}

// Manager provides thread-safe, persistent access to triage.json with live reload detection.
type Manager struct {
	mu      sync.RWMutex
	path    string
	items   map[string]model.TriageResolution
	lastMod time.Time
	lastSz  int64
}

// Load initializes a Manager from path (empty defaults if file doesn't exist yet).
func Load(path string) (*Manager, error) {
	m := &Manager{
		path:  path,
		items: make(map[string]model.TriageResolution),
	}
	if path == "" {
		return m, nil
	}
	if err := m.loadFromDiskLocked(); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return m, nil
		}
		var synErr *json.SyntaxError
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &synErr) || errors.As(err, &typeErr) {
			backup := path + ".corrupt." + time.Now().UTC().Format("20060102-150405")
			if rErr := os.Rename(path, backup); rErr == nil {
				return m, fmt.Errorf("corrupt triage file backed up to %s: %w", backup, err)
			}
			return m, fmt.Errorf("corrupt triage file (%s): %w", path, err)
		}
		return m, err
	}
	return m, nil
}

// Path returns the backing triage.json path.
func (m *Manager) Path() string {
	if m == nil {
		return ""
	}
	return m.path
}

// ReloadIfChanged checks file mtime/size so external edits by the nulliris-triage
// skill sync into the running desktop HUD without polling contents unnecessarily.
func (m *Manager) ReloadIfChanged() bool {
	if m == nil || m.path == "" {
		return false
	}
	info, err := os.Stat(m.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			m.mu.Lock()
			hadItems := len(m.items) > 0
			if hadItems {
				m.items = make(map[string]model.TriageResolution)
				m.lastMod = time.Time{}
				m.lastSz = 0
			}
			m.mu.Unlock()
			return hadItems
		}
		return false
	}

	m.mu.RLock()
	same := info.ModTime().Equal(m.lastMod) && info.Size() == m.lastSz
	m.mu.RUnlock()
	if same {
		return false
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.loadFromDiskLocked(); err != nil {
		return false
	}
	return true
}

func (m *Manager) loadFromDiskLocked() error {
	info, err := os.Stat(m.path)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(m.path)
	if err != nil {
		return err
	}
	if len(data) > 4*1024*1024 {
		return errors.New("triage file exceeds 4 MB limit")
	}
	var parsed triageFile
	if err := json.Unmarshal(data, &parsed); err != nil {
		return err
	}
	next := make(map[string]model.TriageResolution, len(parsed.Resolutions))
	for _, r := range parsed.Resolutions {
		id := strings.ToUpper(strings.TrimSpace(r.FindingID))
		if id == "" {
			continue
		}
		r.FindingID = id
		next[id] = r
	}
	m.items = next
	m.lastMod = info.ModTime()
	m.lastSz = info.Size()
	return nil
}

// Resolve records or updates a resolution for findingID and persists it atomically (0600).
func (m *Manager) Resolve(res model.TriageResolution) error {
	if m == nil {
		return errors.New("triage manager unavailable")
	}
	id := strings.ToUpper(strings.TrimSpace(res.FindingID))
	if id == "" {
		return errors.New("finding_id is required")
	}
	normStatus, err := NormalizeStatus(res.Status)
	if err != nil {
		return err
	}
	res.FindingID = id
	res.Status = normStatus
	if strings.TrimSpace(res.ResolvedAt) == "" {
		res.ResolvedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if strings.TrimSpace(res.ResolvedBy) == "" {
		res.ResolvedBy = "user"
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	prev, existed := m.items[id]
	m.items[id] = res
	if err := m.saveLocked(); err != nil {
		if existed {
			m.items[id] = prev
		} else {
			delete(m.items, id)
		}
		return err
	}
	return nil
}

// Reopen removes a finding resolution from triage.json so it reappears in the Open queue.
func (m *Manager) Reopen(findingID string) error {
	if m == nil {
		return errors.New("triage manager unavailable")
	}
	id := strings.ToUpper(strings.TrimSpace(findingID))
	if id == "" {
		return errors.New("finding_id is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	prev, ok := m.items[id]
	if !ok {
		return errors.New("finding is not currently resolved")
	}
	delete(m.items, id)
	if err := m.saveLocked(); err != nil {
		m.items[id] = prev
		return err
	}
	return nil
}

// Get returns the stored resolution for findingID, if any.
func (m *Manager) Get(findingID string) (model.TriageResolution, bool) {
	if m == nil || findingID == "" {
		return model.TriageResolution{}, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.items[strings.ToUpper(strings.TrimSpace(findingID))]
	return r, ok
}

// IsResolved reports whether findingID currently has a persisted resolution.
func (m *Manager) IsResolved(findingID string) bool {
	_, ok := m.Get(findingID)
	return ok
}

// List returns all resolutions sorted newest-first by ResolvedAt.
func (m *Manager) List() []model.TriageResolution {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]model.TriageResolution, 0, len(m.items))
	for _, r := range m.items {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ResolvedAt != out[j].ResolvedAt {
			return out[i].ResolvedAt > out[j].ResolvedAt
		}
		return out[i].FindingID < out[j].FindingID
	})
	return out
}

func (m *Manager) saveLocked() error {
	if m.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0o700); err != nil {
		return err
	}
	list := make([]model.TriageResolution, 0, len(m.items))
	for _, r := range m.items {
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].ResolvedAt > list[j].ResolvedAt
	})
	payload := triageFile{
		UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
		Resolutions: list,
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, m.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if info, sErr := os.Stat(m.path); sErr == nil {
		m.lastMod = info.ModTime()
		m.lastSz = info.Size()
	}
	return nil
}

// WriteOpenFindingsSnapshot atomically writes the redacted open_findings.json snapshot (0600).
// Raw secrets must never appear inside findings.
func WriteOpenFindingsSnapshot(path string, findings []model.OpenFinding) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if findings == nil {
		findings = []model.OpenFinding{}
	}
	payload := openFindingsFile{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		OpenCount:   len(findings),
		Findings:    findings,
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
