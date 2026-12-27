package export

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/brandofsacrifice/agentstalker/internal/model"
	"github.com/brandofsacrifice/agentstalker/internal/security"
)

// DefaultDir returns the fixed safe export folder (%USERPROFILE%\Documents\AgentStalker-Reports).
// JS callers can never specify arbitrary filesystem write targets.
func DefaultDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Documents", "AgentStalker-Reports"), nil
}

// ReportPayload contains the exported redacted snapshot.
type ReportPayload struct {
	GeneratedAt string                `json:"generated_at"`
	Posture     model.SecurityPosture `json:"posture"`
	Counts      model.EventCounts     `json:"counts"`
	Sessions    []model.AgentSession  `json:"sessions"`
	Events      []model.Event         `json:"events"`
}

// WriteReport writes a double-redacted forensic report (markdown or json) into the safe export folder.
func WriteReport(format string, payload ReportPayload) (string, error) {
	dir, err := DefaultDir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	ts := time.Now().Format("20060102-150405")
	var ext, body string
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		ext = "json"
		raw, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return "", err
		}
		body = string(raw)
	default:
		ext = "md"
		body = renderMarkdown(payload)
	}

	// Second-pass defense-in-depth secret redaction before touching disk.
	body = security.Redact(body).Text

	path := filepath.Join(dir, fmt.Sprintf("agentstalker-audit-%s.%s", ts, ext))
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func renderMarkdown(p ReportPayload) string {
	var b strings.Builder
	b.WriteString("# AgentStalker Redacted Audit Report\n\n")
	fmt.Fprintf(&b, "- **Generated:** `%s`\n", p.GeneratedAt)
	fmt.Fprintf(&b, "- **Engine:** `AgentStalker v%s` (`0` listening ports, `0` LLM tokens spent)\n", p.Posture.EngineVersion)
	fmt.Fprintf(&b, "- **CSP Mode:** `%s`\n", p.Posture.CSPMode)
	fmt.Fprintf(&b, "- **Secrets Shielded (Session Total):** `%d`\n", p.Posture.SecretsRedactedTotal)
	fmt.Fprintf(&b, "- **Events Exported:** `%d`\n\n", len(p.Events))

	b.WriteString("## Risk Breakdown\n\n")
	fmt.Fprintf(&b, "| Severity | Count |\n| :--- | ---: |\n")
	fmt.Fprintf(&b, "| CRITICAL | %d |\n", p.Posture.AlertsBySeverity["critical"])
	fmt.Fprintf(&b, "| HIGH | %d |\n", p.Posture.AlertsBySeverity["high"])
	fmt.Fprintf(&b, "| WARN | %d |\n\n", p.Posture.AlertsBySeverity["warn"])

	if len(p.Posture.RedactionByType) > 0 {
		b.WriteString("## Redaction Shield Telemetry (No Raw Values Stored)\n\n")
		b.WriteString("| Secret Pattern | Redacted Count |\n| :--- | ---: |\n")
		for k, v := range p.Posture.RedactionByType {
			fmt.Fprintf(&b, "| `%s` | %d |\n", k, v)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Sessions\n\n")
	b.WriteString("| Agent | Session | Status | Actions | Exec | Thinking | Risk |\n")
	b.WriteString("| :--- | :--- | :--- | ---: | ---: | ---: | :--- |\n")
	for _, s := range p.Sessions {
		fmt.Fprintf(&b, "| `%s` | %s | `%s` | %d | %d | %d | `%s` |\n",
			s.AgentType, safeMD(s.Title), s.Status, s.ActionCount, s.ExecCount, s.ThinkingCount, s.HighestRisk)
	}
	b.WriteString("\n## Events\n\n")
	for _, ev := range p.Events {
		fmt.Fprintf(&b, "### [%s] `%s` · `%s` · `%s`\n", strings.ToUpper(string(ev.RiskLevel)), ev.Timestamp, ev.AgentType, ev.Kind)
		fmt.Fprintf(&b, "**%s**\n\n", safeMD(ev.Title))
		if ev.Command != "" {
			fmt.Fprintf(&b, "```text\n%s\n```\n\n", ev.Command)
		}
		if len(ev.RiskRules) > 0 {
			for _, r := range ev.RiskRules {
				fmt.Fprintf(&b, "- **%s** (`%s`): %s\n", r.RuleID, r.Severity, r.Title)
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}

func safeMD(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")
}
