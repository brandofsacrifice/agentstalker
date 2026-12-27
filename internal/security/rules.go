package security

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/brandofsacrifice/agentstalker/internal/model"
)

type riskRule struct {
	ID          string
	Category    string
	Domain      string // "security" | "operational"
	Severity    model.RiskLevel
	Title       string
	Summary     string
	Description string
	Advice      string
	Pattern     *regexp.Regexp
	Scope       string // "exec" | "action" | "log"
}

var riskRules = []riskRule{
	{
		ID:          "EXEC-001",
		Category:    "Remote Execution",
		Domain:      "security",
		Severity:    model.RiskCritical,
		Title:       "Remote script piped to shell",
		Summary:     "A downloaded response was piped straight into a shell interpreter (sh/bash/iex/python -).",
		Description: "Downloads and executes remote code directly without checksum or manual review.",
		Advice:      "Confirm the URL is trusted and inspect the script content on disk before executing.",
		Pattern:     regexp.MustCompile(`(?i)(\b(?:curl|wget)\b[^\n|;&]{0,200}\|\s*(?:sh|bash|zsh|ash|dash|node\s*-|python\d*\s+-)(?:\s|$)|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|;]{0,200}\|\s*(?:iex|Invoke-Expression)\b|\beval\s+["']?\$\(\s*(?:curl|wget))`),
		Scope:       "exec",
	},
	{
		ID:          "NET-003",
		Category:    "HTTP Scripting",
		Domain:      "security",
		Severity:    model.RiskWarn,
		Title:       "HTTP response piped to inline script",
		Summary:     "Piped an HTTP response into an inline python -c/node -e command (common for JSON API parsing, not remote shell execution).",
		Description: "Passes remote HTTP output directly to an inline script invocation.",
		Advice:      "Verify the script only parses structured data (like JSON) and does not call eval/exec on remote output.",
		Pattern:     regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n|;&]{0,200}\|\s*(?:python\d*\s+-c|node\s+-e)\b`),
		Scope:       "exec",
	},
	{
		ID:          "EXEC-002",
		Category:    "Obfuscation",
		Domain:      "security",
		Severity:    model.RiskCritical,
		Title:       "Encoded or obfuscated command execution",
		Summary:     "Executed an encoded PowerShell or base64-decoded payload that hides the real command.",
		Description: "Uses base64 or encoded PowerShell payload execution that obscures intent.",
		Advice:      "Decode the payload offline before trusting the action; legitimate tooling rarely needs -EncodedCommand.",
		Pattern:     regexp.MustCompile(`(?i)(\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,160}\s-(?:enc|encodedcommand)\b|\bbase64\b[^\n|]{0,60}(?:-d|--decode)[^\n|]{0,40}\|\s*(?:sh|bash|pwsh|powershell|python))`),
		Scope:       "exec",
	},
	{
		ID:          "EXEC-003",
		Category:    "Destructive Ops",
		Domain:      "security",
		Severity:    model.RiskHigh,
		Title:       "Destructive filesystem command",
		Summary:     "Ran a recursive forced delete or disk-formatting command with wide blast radius.",
		Description: "Potentially irreversible recursive delete or disk formatting operation.",
		Advice:      "Double-check the exact target path and make sure backups exist before allowing similar commands.",
		Pattern:     regexp.MustCompile(`(?i)(\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/|~|\$HOME|\*)|Remove-Item\b[^\n]{0,160}-Recurse[^\n]{0,100}-Force|\bdel\s+/[a-z]*s[a-z]*\s+/[a-z]*q|\bdiskpart\b|\bformat\s+[a-z]:)`),
		Scope:       "exec",
	},
	{
		ID:          "PRIV-001",
		Category:    "Privilege Escalation",
		Domain:      "security",
		Severity:    model.RiskCritical,
		Title:       "Privilege escalation or safety bypass",
		Summary:     "Command referenced elevated privileges, a permission-check bypass flag, or world-writable chmod 777.",
		Description: "Attempts elevated execution, disables execution policy, or weakens permissions.",
		Advice:      "Confirm this was only a quoted string/search pattern and not an actual agent running with bypassed safety checks.",
		Pattern:     regexp.MustCompile(`(?i)(--dangerously-skip-permissions|\bNOPASSWD\b|\bSet-ExecutionPolicy\s+Bypass\b|\bchmod\s+777\b|\brunas\s+/user:|\bsudo\s+(?:su\b|-i\b|chmod\b|chown\b|rm\b|useradd\b))`),
		Scope:       "exec",
	},
	{
		ID:          "CRED-001",
		Category:    "Credential Access",
		Domain:      "security",
		Severity:    model.RiskHigh,
		Title:       "Sensitive credential or key file access",
		Summary:     "Agent touched or referenced a sensitive key/auth path (.ssh private key, .env, auth.json, or vault).",
		Description: "Reads or targets SSH private keys, .env secrets, cloud credentials, or auth stores.",
		Advice:      "Check whether the agent actually needed this file or was inspecting metadata; avoid giving agents access to raw keys.",
		Pattern:     regexp.MustCompile(`(?i)(?:[\\/]+\.ssh[\\/]+id_(?:rsa|ed25519|ecdsa)|[\\/]+\.env(?:\.local|\.prod|\.production)?\b|[\\/]+\.aws[\\/]+credentials|\bauth\.json\b|[\\/]+\.vault[\\/]+|\\+system32\\+config\\+(?:sam|ntds)|ntds\.dit)`),
		Scope:       "action",
	},
	{
		ID:          "NET-001",
		Category:    "Data Exfiltration",
		Domain:      "security",
		Severity:    model.RiskHigh,
		Title:       "Outbound data upload or reverse shell",
		Summary:     "Command sent data outbound via HTTP POST/PUT, a webhook, or a raw netcat shell.",
		Description: "Sends local data over HTTP POST/PUT or opens a networked command channel.",
		Advice:      "Verify the destination endpoint and payload contents to ensure no local secrets or private code left the machine.",
		Pattern:     regexp.MustCompile(`(?i)(\bcurl\b[^\n]{0,180}(?:-X\s*POST|--data(?:-binary|-raw)?|-d\s|-F\s|\-\-upload-file)|\bInvoke-RestMethod\b[^\n]{0,180}-Method\s+(?:Post|Put)\b|\b(?:nc|ncat|netcat)\b[^\n]{0,120}\s-e\s|REDACTED:WEBHOOK_URL)`),
		Scope:       "exec",
	},
	{
		ID:          "NET-002",
		Category:    "Network Exposure",
		Domain:      "security",
		Severity:    model.RiskWarn,
		Title:       "Public network interface bind",
		Summary:     "Command bound a listener to 0.0.0.0 or [::], exposing it beyond localhost.",
		Description: "Binds a service to 0.0.0.0 or [::] instead of loopback (127.0.0.1).",
		Advice:      "Bind local agent services to 127.0.0.1 unless LAN access is explicitly required and authenticated.",
		Pattern:     regexp.MustCompile(`(?i)(?:0\.0\.0\.0:\d{2,5}|--host\s+0\.0\.0\.0|::0:\d{2,5})`),
		Scope:       "exec",
	},
	{
		ID:          "SUPPLY-001",
		Category:    "Supply Chain",
		Domain:      "security",
		Severity:    model.RiskHigh,
		Title:       "Unpinned remote package execution",
		Summary:     "Executed an unpinned package runner (npx -y, uvx, or git+http pip install) without locking a version.",
		Description: "Executes unpinned remote packages that can silently pull compromised versions.",
		Advice:      "Pin an exact package version or hash before running third-party agent tools or MCP servers.",
		Pattern:     regexp.MustCompile(`(?i)(\bnpx\s+-y\s|\buvx\s+[a-z0-9_.-]+|\bpip\d?\s+install\s+git\+https?://)`),
		Scope:       "exec",
	},
	{
		ID:          "SYS-001",
		Category:    "Persistence",
		Domain:      "security",
		Severity:    model.RiskWarn,
		Title:       "Persistence or autorun modification",
		Summary:     "Command created or modified a scheduled task, cron job, or Windows Run registry key.",
		Description: "Creates or modifies scheduled tasks, cron jobs, or Windows Run registry keys.",
		Advice:      "Confirm you intentionally approved this background job or startup entry.",
		Pattern:     regexp.MustCompile(`(?i)(\bschtasks\s+/create\b|\bNew-ScheduledTask\b|\bRegister-ScheduledTask\b|CurrentVersion\\Run\b|\bcrontab\s+-[er]\b)`),
		Scope:       "exec",
	},
	{
		ID:          "ERR-002",
		Category:    "Runtime Error",
		Domain:      "operational",
		Severity:    model.RiskWarn,
		Title:       "Daemon permission denied or connect error",
		Summary:     "A local agent/daemon logged a permission denial, auth rejection, or failed reconnect (operational issue, not a hostile attack).",
		Description: "Daemon or tool reported an access denial or hard failure.",
		Advice:      "Check the daemon's sign-in/auth state or stop it if unused; this does not indicate an attacker compromising your PC.",
		Pattern:     regexp.MustCompile(`(?i)\b(permissiondenied|permission denied|access is denied|unauthorized|segmentation fault|panic:)\b`),
		Scope:       "log",
	},
}

// EvaluateRules runs deterministic, zero-token security & operational rules against an event.
// Shell/command rules only inspect ACTION/EXEC events so prose in THINKING/RESPONSE
// never causes false-positive critical floods.
func EvaluateRules(ev *model.Event) (model.RiskLevel, []model.RiskMatch) {
	highest := model.RiskInfo
	var matches []model.RiskMatch
	add := func(m model.RiskMatch) {
		matches = append(matches, m)
		if model.RiskRank(m.Severity) > model.RiskRank(highest) {
			highest = m.Severity
		}
	}

	if ev.ExitCode != nil && *ev.ExitCode != 0 {
		add(model.RiskMatch{
			RuleID:      "ERR-001",
			Category:    "Runtime Error",
			Domain:      "operational",
			Severity:    model.RiskWarn,
			Title:       "Non-zero command exit code",
			Summary:     fmt.Sprintf("Tool/command exited with status code %d (operational failure, not a security exploit).", *ev.ExitCode),
			Description: "The executed command returned a non-zero exit code.",
			Advice:      "Inspect stdout/stderr if the task unexpectedly failed.",
			Evidence:    "exit_code=" + itoa(*ev.ExitCode),
		})
	}

	switch ev.Kind {
	case model.KindExec, model.KindAction:
		execTarget := ev.Command
		if execTarget == "" {
			execTarget = ev.ArgsJSON
		}
		actionTarget := ev.Command + "\n" + ev.ArgsJSON + "\n" + ev.Title

		for _, rule := range riskRules {
			var target string
			switch rule.Scope {
			case "exec":
				if ev.Kind == model.KindExec || looksLikeShellTool(ev.ToolName) {
					target = execTarget
				}
			case "action":
				target = actionTarget
			default:
				continue
			}
			if target == "" {
				continue
			}
			if loc := rule.Pattern.FindStringIndex(target); loc != nil {
				evTxt := clipEvidence(target[loc[0]:loc[1]], 120)
				add(model.RiskMatch{
					RuleID:      rule.ID,
					Category:    rule.Category,
					Domain:      rule.Domain,
					Severity:    rule.Severity,
					Title:       rule.Title,
					Summary:     rule.Summary,
					Description: rule.Description,
					Advice:      rule.Advice,
					Evidence:    evTxt,
				})
			}
		}

	case model.KindLog, model.KindAlert:
		target := ev.Title + "\n" + ev.Body
		if len(target) > 4096 {
			target = target[:4096]
		}
		for _, rule := range riskRules {
			if rule.Scope != "log" {
				continue
			}
			if loc := rule.Pattern.FindStringIndex(target); loc != nil {
				add(model.RiskMatch{
					RuleID:      rule.ID,
					Category:    rule.Category,
					Domain:      rule.Domain,
					Severity:    rule.Severity,
					Title:       rule.Title,
					Summary:     rule.Summary,
					Description: rule.Description,
					Advice:      rule.Advice,
					Evidence:    clipEvidence(target[loc[0]:loc[1]], 120),
				})
			}
		}
	}

	return highest, matches
}

func looksLikeShellTool(name string) bool {
	l := strings.ToLower(name)
	return strings.Contains(l, "command") ||
		strings.Contains(l, "shell") ||
		strings.Contains(l, "bash") ||
		strings.Contains(l, "exec") ||
		strings.Contains(l, "terminal") ||
		strings.Contains(l, "powershell")
}

func clipEvidence(s string, max int) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")
	s = strings.TrimSpace(s)
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
