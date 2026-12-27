package security

import (
	"regexp"
	"strings"

	"github.com/brandofsacrifice/agentstalker/internal/model"
)

type riskRule struct {
	ID          string
	Category    string
	Severity    model.RiskLevel
	Title       string
	Description string
	Pattern     *regexp.Regexp
	Scope       string // "exec" | "action" | "log"
}

var riskRules = []riskRule{
	{
		ID:          "EXEC-001",
		Category:    "Remote Execution",
		Severity:    model.RiskCritical,
		Title:       "Remote script piped to shell",
		Description: "Downloads and executes remote code directly without verification.",
		Pattern:     regexp.MustCompile(`(?i)(\b(?:curl|wget)\b[^\n|;&]{0,200}\|\s*(?:sh|bash|zsh|ash|dash|python\d*|node)\b|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|;]{0,200}\|\s*(?:iex|Invoke-Expression)\b|\beval\s+["']?\$\(\s*(?:curl|wget))`),
		Scope:       "exec",
	},
	{
		ID:          "EXEC-002",
		Category:    "Obfuscation",
		Severity:    model.RiskCritical,
		Title:       "Encoded or obfuscated command execution",
		Description: "Uses base64 or encoded PowerShell payload execution that obscures intent.",
		Pattern:     regexp.MustCompile(`(?i)(\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,160}\s-(?:enc|encodedcommand)\b|\bbase64\b[^\n|]{0,60}(?:-d|--decode)[^\n|]{0,40}\|\s*(?:sh|bash|pwsh|powershell|python))`),
		Scope:       "exec",
	},
	{
		ID:          "EXEC-003",
		Category:    "Destructive Ops",
		Severity:    model.RiskHigh,
		Title:       "Destructive filesystem command",
		Description: "Potentially irreversible recursive delete or disk formatting operation.",
		Pattern:     regexp.MustCompile(`(?i)(\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/|~|\$HOME|\*)|Remove-Item\b[^\n]{0,160}-Recurse[^\n]{0,100}-Force|\bdel\s+/[a-z]*s[a-z]*\s+/[a-z]*q|\bdiskpart\b|\bformat\s+[a-z]:)`),
		Scope:       "exec",
	},
	{
		ID:          "PRIV-001",
		Category:    "Privilege Escalation",
		Severity:    model.RiskCritical,
		Title:       "Privilege escalation or safety bypass",
		Description: "Attempts elevated execution, disables execution policy, or weakens permissions.",
		Pattern:     regexp.MustCompile(`(?i)(--dangerously-skip-permissions|\bNOPASSWD\b|\bSet-ExecutionPolicy\s+Bypass\b|\bchmod\s+777\b|\brunas\s+/user:|\bsudo\s+(?:su\b|-i\b|chmod\b|chown\b|rm\b|useradd\b))`),
		Scope:       "exec",
	},
	{
		ID:          "CRED-001",
		Category:    "Credential Access",
		Severity:    model.RiskHigh,
		Title:       "Sensitive credential or key file access",
		Description: "Reads or targets SSH private keys, .env secrets, cloud credentials, or auth stores.",
		Pattern:     regexp.MustCompile(`(?i)(?:[\\/]+\.ssh[\\/]+id_(?:rsa|ed25519|ecdsa)|[\\/]+\.env(?:\.local|\.prod|\.production)?\b|[\\/]+\.aws[\\/]+credentials|\bauth\.json\b|[\\/]+\.vault[\\/]+|\\+system32\\+config\\+(?:sam|ntds)|ntds\.dit)`),
		Scope:       "action",
	},
	{
		ID:          "NET-001",
		Category:    "Data Exfiltration",
		Severity:    model.RiskHigh,
		Title:       "Outbound data upload or reverse shell",
		Description: "Sends local data over HTTP POST/PUT or opens a networked command channel.",
		Pattern:     regexp.MustCompile(`(?i)(\bcurl\b[^\n]{0,180}(?:-X\s*POST|--data(?:-binary|-raw)?|-d\s|-F\s|\-\-upload-file)|\bInvoke-RestMethod\b[^\n]{0,180}-Method\s+(?:Post|Put)\b|\b(?:nc|ncat|netcat)\b[^\n]{0,120}\s-e\s|REDACTED:WEBHOOK_URL)`),
		Scope:       "exec",
	},
	{
		ID:          "NET-002",
		Category:    "Network Exposure",
		Severity:    model.RiskWarn,
		Title:       "Public network interface bind",
		Description: "Binds a service to 0.0.0.0 or [::] instead of loopback (127.0.0.1).",
		Pattern:     regexp.MustCompile(`(?i)(?:0\.0\.0\.0:\d{2,5}|--host\s+0\.0\.0\.0|::0:\d{2,5})`),
		Scope:       "exec",
	},
	{
		ID:          "SUPPLY-001",
		Category:    "Supply Chain",
		Severity:    model.RiskHigh,
		Title:       "Unpinned remote package execution",
		Description: "Executes unpinned remote packages that can silently pull compromised versions.",
		Pattern:     regexp.MustCompile(`(?i)(\bnpx\s+-y\s|\buvx\s+[a-z0-9_.-]+|\bpip\d?\s+install\s+git\+https?://)`),
		Scope:       "exec",
	},
	{
		ID:          "SYS-001",
		Category:    "Persistence",
		Severity:    model.RiskWarn,
		Title:       "Persistence or autorun modification",
		Description: "Creates or modifies scheduled tasks, cron jobs, or Windows Run registry keys.",
		Pattern:     regexp.MustCompile(`(?i)(\bschtasks\s+/create\b|\bNew-ScheduledTask\b|\bRegister-ScheduledTask\b|CurrentVersion\\Run\b|\bcrontab\s+-[er]\b)`),
		Scope:       "exec",
	},
	{
		ID:          "ERR-002",
		Category:    "Runtime Error",
		Severity:    model.RiskWarn,
		Title:       "Permission denied or execution failure",
		Description: "Daemon or tool reported an access denial or hard failure.",
		Pattern:     regexp.MustCompile(`(?i)\b(permissiondenied|permission denied|access is denied|unauthorized|segmentation fault|panic:)\b`),
		Scope:       "log",
	},
}

// EvaluateRules runs deterministic, zero-token security rules against an event.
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
			Severity:    model.RiskWarn,
			Title:       "Non-zero command exit code",
			Description: "The executed command returned a failure status.",
			Evidence:    "exit_code=" + itoa(*ev.ExitCode),
		})
	}

	switch ev.Kind {
	case model.KindExec, model.KindAction:
		// Only scan command + structured args (never thinking prose).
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
				add(model.RiskMatch{
					RuleID:      rule.ID,
					Category:    rule.Category,
					Severity:    rule.Severity,
					Title:       rule.Title,
					Description: rule.Description,
					Evidence:    clipEvidence(target[loc[0]:loc[1]], 120),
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
					Severity:    rule.Severity,
					Title:       rule.Title,
					Description: rule.Description,
					Evidence:    clipEvidence(target[loc[0]:loc[1]], 120),
				})
			}
		}
		if ev.Kind == model.KindAlert && model.RiskRank(highest) < model.RiskRank(model.RiskHigh) {
			highest = model.RiskHigh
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
