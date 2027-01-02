// Package guard checks a tool call before it runs, as a Claude Code PreToolUse hook.
package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/brandofsacrifice/nulliris/internal/model"
	"github.com/brandofsacrifice/nulliris/internal/security"
)

const maxInputBytes = 16 * 1024 * 1024

type hookInput struct {
	HookEventName string          `json:"hook_event_name"`
	ToolName      string          `json:"tool_name"`
	ToolInput     json.RawMessage `json:"tool_input"`
}

type hookOutput struct {
	HookSpecificOutput decision `json:"hookSpecificOutput"`
}

type decision struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason"`
}

// ValidMode reports whether mode is a supported response to a critical finding.
func ValidMode(mode string) bool { return mode == "ask" || mode == "deny" }

// Run reads one hook payload from in. If the call matches a critical rule it writes a decision
// (mode) to out; otherwise it writes nothing, leaving the agent's normal permission flow in charge.
// It never approves a call.
func Run(mode string, in io.Reader, out io.Writer) error {
	if !ValidMode(mode) {
		return errors.New("guard mode must be ask or deny")
	}
	data, err := io.ReadAll(io.LimitReader(in, maxInputBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxInputBytes {
		return errors.New("hook input exceeds 16 MB")
	}
	var h hookInput
	if err := json.Unmarshal(data, &h); err != nil {
		return fmt.Errorf("unreadable hook input: %w", err)
	}
	if h.HookEventName != "PreToolUse" || h.ToolName == "" {
		return errors.New("expected a PreToolUse hook payload")
	}

	ev := model.Event{
		Kind:     model.KindAction,
		ToolName: h.ToolName,
		ArgsJSON: security.Redact(string(h.ToolInput)).Text,
	}
	if h.ToolName == "Bash" || h.ToolName == "PowerShell" {
		var in struct {
			Command string `json:"command"`
		}
		if err := json.Unmarshal(h.ToolInput, &in); err != nil {
			return fmt.Errorf("unreadable tool input: %w", err)
		}
		ev.Kind = model.KindExec
		ev.Command = security.Redact(in.Command).Text
	}

	level, matches := security.EvaluateRules(&ev)
	if level != model.RiskCritical {
		return nil
	}
	// Name the rules, never the command: the reason is shown to the agent and written to its log.
	var why []string
	for _, m := range matches {
		if m.Severity == model.RiskCritical {
			why = append(why, m.RuleID+" "+m.Title)
		}
	}
	return json.NewEncoder(out).Encode(hookOutput{decision{
		HookEventName:            "PreToolUse",
		PermissionDecision:       mode,
		PermissionDecisionReason: "NullIris: " + strings.Join(why, "; "),
	}})
}
