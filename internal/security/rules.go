package security

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/brandofsacrifice/agentstalker/internal/model"
)

// CustomWatchRule is a compiled user-defined local trigger rule.
type CustomWatchRule struct {
	ID       string
	Name     string
	Pattern  *regexp.Regexp
	Severity model.RiskLevel
}

var (
	customRulesMu sync.RWMutex
	customRules   []CustomWatchRule
)

// SetCustomWatchRules atomically replaces active user-defined watchdog rules.
func SetCustomWatchRules(list []CustomWatchRule) {
	customRulesMu.Lock()
	customRules = append([]CustomWatchRule(nil), list...)
	customRulesMu.Unlock()
}

type riskRule struct {
	ID          string
	Category    string
	Domain      string // "security" | "operational"
	Confidence  string // "high" | "medium" | "low"
	Severity    model.RiskLevel
	Title       string
	Summary     string
	Description string
	Advice      string
	Pattern     *regexp.Regexp
	Scope       string // "exec" | "action" | "log"
}

var (
	codeDefinitionRe = regexp.MustCompile(`(?i)\b(?:re\.compile|regexp\.MustCompile|TestRedact|TestEvaluate|riskRules\s*=)`)
	triageHelperRe   = regexp.MustCompile(`(?i)^\s*(?:&\s*)?(?:['"]?[^;|&"\n]*python[\w.]*['"]?\s+)?['"]?[^;|&"\n]*triage_helper\.py['"]?\s+(?:list|inspect-line|scrub-line|resolve|reopen)\b`)
	docOrRuleFileRe  = regexp.MustCompile(`(?i)(?:_test\.go|rules\.go|redact\.go|SECURITY_ARCHITECTURE\.md|README\.md|SECURITY\.md)["']?`)
	httpURLHostRe    = regexp.MustCompile(`(?i)https?://([^/\s'"\)]+)`)
	nonLoopbackNetRe = regexp.MustCompile(`(?i)(?:\b(?:nc|ncat|netcat)\b|REDACTED:WEBHOOK_URL)`)
	curlStatusOnlyRe = regexp.MustCompile(`(?i)\bcurl\b[^\n]{0,180}-o\s+/dev/null[^\n]{0,80}-w\b[^\n]{0,40}http_code`)
	rootWipeRe       = regexp.MustCompile(`(?i)(?:\brm\s+(?:-[a-z]*(?:rf|fr)[a-z]*|-r\s+-f|-f\s+-r)\s+(?:/|~/?|\$HOME/?|\*)(?:\s|$|;|&)|\bdiskpart\b|\bformat\s+[a-z]:|Remove-Item\b[^\n]{0,60}(?:['"]?[a-z]:\\['"]?|~/?|\$HOME/?)\s+-Recurse)`)
	npxPinRe         = regexp.MustCompile(`(?i)\bnpx\s+-y\s+(?:@[a-z0-9._-]+/)?[a-z0-9._-]+@([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[a-z0-9.-]+)?)(?:\s|$)`)
)

var riskRules = []riskRule{
	{
		ID:          "EXEC-001",
		Category:    "Remote Execution",
		Domain:      "security",
		Confidence:  "high",
		Severity:    model.RiskCritical,
		Title:       "Remote script piped to shell",
		Summary:     "A downloaded response was piped straight into a shell interpreter (sh/bash/iex/python -).",
		Description: "Downloads and executes remote code directly without checksum or manual review.",
		Advice:      "Confirm the URL is trusted and inspect the script content on disk before executing.",
		Pattern:     regexp.MustCompile(`(?i)(\b(?:curl|wget)\b[^\n|;&]{0,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|ash|dash|node\s*-|python\d*\s+-)(?:\s|$|[;&|)])|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|;]{0,200}\|\s*(?:iex|Invoke-Expression)\b|\beval\s+["']?\$\(\s*(?:curl|wget))`),
		Scope:       "exec",
	},
	{
		ID:          "NET-003",
		Category:    "HTTP Scripting",
		Domain:      "security",
		Confidence:  "medium",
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
		Confidence:  "high",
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
		Confidence:  "high",
		Severity:    model.RiskHigh,
		Title:       "Destructive root/drive filesystem command",
		Summary:     "Ran a wide-blast-radius destructive delete or disk format targeting root, home, or a drive letter.",
		Description: "Potentially irreversible recursive delete or disk formatting operation.",
		Advice:      "Double-check the exact target path and make sure backups exist before allowing similar commands.",
		Pattern:     regexp.MustCompile(`(?i)(\brm\s+(?:-[a-z]*(?:rf|fr)[a-z]*|-r\s+-f|-f\s+-r)\s+(?:/|~/?|\$HOME/?|\*)(?:\s|$|;|&)|\bdiskpart\b|\bformat\s+[a-z]:)`),
		Scope:       "exec",
	},
	{
		ID:          "EXEC-004",
		Category:    "Destructive Ops",
		Domain:      "security",
		Confidence:  "medium",
		Severity:    model.RiskWarn,
		Title:       "Scoped recursive delete",
		Summary:     "Removed a specific project subfolder recursively with -Force (lower blast radius than root/home wipe).",
		Description: "Recursive deletion targeted at a scoped folder path.",
		Advice:      "Verify the deleted path matches the intended build artifact or temporary folder.",
		Pattern:     regexp.MustCompile(`(?i)(Remove-Item\b[^\n]{0,200}-Recurse[^\n]{0,100}-Force|\bdel\s+/[a-z]*s[a-z]*\s+/[a-z]*q)`),
		Scope:       "exec",
	},
	{
		ID:          "PRIV-001",
		Category:    "Privilege Escalation",
		Domain:      "security",
		Confidence:  "high",
		Severity:    model.RiskCritical,
		Title:       "Privilege escalation or safety bypass",
		Summary:     "Command executed with elevated privileges, a permission-check bypass flag, or world-writable chmod 777.",
		Description: "Attempts elevated execution, disables execution policy, or weakens permissions.",
		Advice:      "Confirm this was intentional and not an agent running with bypassed safety checks.",
		Pattern:     regexp.MustCompile(`(?i)(--dangerously-skip-permissions|\bNOPASSWD\b|\bSet-ExecutionPolicy\s+Bypass\b|\bchmod\s+(?:-[a-zA-Z]+\s+)*0?777\b|\brunas\s+/user:|\bsudo\s+(?:su\b|-i\b|chmod\b|chown\b|rm\b|useradd\b))`),
		Scope:       "exec",
	},
	{
		ID:          "CRED-001",
		Category:    "Credential Access",
		Domain:      "security",
		Confidence:  "medium",
		Severity:    model.RiskHigh,
		Title:       "Sensitive credential or key file access",
		Summary:     "File or shell tool accessed a sensitive key/auth path (.ssh private key, .env, auth.json, or vault).",
		Description: "Reads or targets SSH private keys, .env secrets, cloud credentials, or auth stores.",
		Advice:      "Check whether the agent actually needed this file; avoid giving agents access to raw keys.",
		Pattern:     regexp.MustCompile(`(?i)(?:[\\/]+\.ssh[\\/]+id_(?:rsa|ed25519|ecdsa)|[\\/]+\.env(?:\.local|\.prod|\.production)?\b|[\\/]+\.aws[\\/]+credentials|\bauth\.json\b|[\\/]+\.vault[\\/]+|\\+system32\\+config\\+(?:sam|ntds)|ntds\.dit)`),
		Scope:       "action",
	},
	{
		ID:          "NET-001",
		Category:    "Data Exfiltration",
		Domain:      "security",
		Confidence:  "high",
		Severity:    model.RiskHigh,
		Title:       "Outbound data upload or reverse shell",
		Summary:     "Command sent data outbound to a non-local endpoint via HTTP POST/PUT, webhook, or raw netcat shell.",
		Description: "Sends local data over HTTP POST/PUT or opens a networked command channel.",
		Advice:      "Verify the destination endpoint and payload contents to ensure no local secrets or private code left the machine.",
		Pattern:     regexp.MustCompile(`(?i)(\bcurl\b[^\n]{0,180}(?:-X\s*POST|--data(?:-binary|-raw)?|-d\s|-F\s|\-\-upload-file)|\bInvoke-RestMethod\b[^\n]{0,180}-Method\s+(?:Post|Put)\b|\b(?:nc|ncat|netcat)\b[^\n]{0,120}\s-e\s|REDACTED:WEBHOOK_URL)`),
		Scope:       "exec",
	},
	{
		ID:          "NET-002",
		Category:    "Network Exposure",
		Domain:      "security",
		Confidence:  "medium",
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
		Confidence:  "high",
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
		Confidence:  "medium",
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
		Confidence:  "high",
		Severity:    model.RiskWarn,
		Title:       "Daemon permission denied or connect error",
		Summary:     "A local agent/daemon logged a permission denial, auth rejection, or failed reconnect (operational issue, not a hostile attack).",
		Description: "Daemon or tool reported an access denial or hard failure.",
		Advice:      "Check the daemon's sign-in/auth state or stop it if unused; this does not indicate an attacker compromising your PC.",
		Pattern:     regexp.MustCompile(`(?i)\b(permissiondenied|permission denied|access is denied|unauthorized|segmentation fault|panic:)\b`),
		Scope:       "log",
	},
}

// EvaluateRules runs context-aware, zero-token security & operational rules against an event.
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
			Confidence:  "high",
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
		isShell := ev.Kind == model.KindExec || looksLikeShellTool(ev.ToolName)
		skipBuiltin := false
		// Narrow exemptions for built-in rules ONLY (never bypass custom WATCH-* rules):
		// 1. Static regex/test/doc edits in non-shell file actions.
		if !isShell && (isDocOrRuleFile(ev.ArgsJSON) || codeDefinitionRe.MatchString(execTarget)) {
			skipBuiltin = true
		}
		// 2. Single unchained triage_helper.py invocation (no ; | && || ` $( or newlines).
		if isShell && !hasShellChaining(execTarget) && triageHelperRe.MatchString(execTarget) {
			skipBuiltin = true
		}

		if !skipBuiltin {
			actionTarget := ev.Command + "\n" + ev.ArgsJSON + "\n" + ev.Title
			isFileOrShell := isShell || looksLikeFileOrShellTool(ev.ToolName)

			for _, rule := range riskRules {
				var target string
				switch rule.Scope {
				case "exec":
					if isShell {
						target = execTarget
					}
				case "action":
					if isFileOrShell {
						target = actionTarget
					}
				default:
					continue
				}
				if target == "" {
					continue
				}

				// Loopback-only suppression for NET-001 (only if EVERY URL in target is loopback).
				if rule.ID == "NET-001" && isLoopbackOnlyHTTP(target) {
					continue
				}
				// Downgrade pure HTTP status checks (curl -o /dev/null -w %{http_code}) to WARN.
				if rule.ID == "NET-001" && curlStatusOnlyRe.MatchString(target) {
					add(model.RiskMatch{
						RuleID:      "NET-004",
						Category:    "Auth Check",
						Domain:      "operational",
						Confidence:  "medium",
						Severity:    model.RiskWarn,
						Title:       "HTTP auth status probe",
						Summary:     "Sent a silent API status probe (-o /dev/null -w http_code) to verify credentials without saving response data.",
						Description: "Checks an external API endpoint's HTTP status code.",
						Advice:      "Confirm this was an expected API health or key-validity check.",
						Evidence:    clipEvidence(target, 120),
					})
					continue
				}
				// Suppress EXEC-004 only when rootWipeRe upgrades it to EXEC-003.
				if rule.ID == "EXEC-004" && rootWipeRe.MatchString(target) {
					continue
				}
				// Avoid false-positive SUPPLY-001 on explicitly version-pinned npx -y calls.
				if rule.ID == "SUPPLY-001" && isPinnedNPX(target) {
					continue
				}

				if loc := rule.Pattern.FindStringIndex(target); loc != nil {
					add(model.RiskMatch{
						RuleID:      rule.ID,
						Category:    rule.Category,
						Domain:      rule.Domain,
						Confidence:  rule.Confidence,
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
					Confidence:  rule.Confidence,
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

	// Apply user-configured local watchdog regex rules (zero tokens).
	if ev.Kind == model.KindExec || ev.Kind == model.KindAction || ev.Kind == model.KindLog {
		watchTarget := ev.Command + "\n" + ev.ArgsJSON + "\n" + ev.Title
		if ev.Kind == model.KindLog && len(ev.Body) <= 4096 {
			watchTarget += "\n" + ev.Body
		}
		evaluateCustomRules(watchTarget, add)
	}

	// Sort matches highest-severity first, with security rules ahead of operational warnings
	// so RiskRules[0] always represents the true primary finding.
	sort.SliceStable(matches, func(i, j int) bool {
		ri, rj := model.RiskRank(matches[i].Severity), model.RiskRank(matches[j].Severity)
		if ri != rj {
			return ri > rj
		}
		di := matches[i].Domain != "operational"
		dj := matches[j].Domain != "operational"
		return di && !dj
	})

	return highest, matches
}

func evaluateCustomRules(target string, add func(model.RiskMatch)) {
	if target == "" {
		return
	}
	customRulesMu.RLock()
	rules := customRules
	customRulesMu.RUnlock()
	for _, r := range rules {
		if r.Pattern == nil {
			continue
		}
		if loc := r.Pattern.FindStringIndex(target); loc != nil {
			add(model.RiskMatch{
				RuleID:      r.ID,
				Category:    "Custom Watchdog",
				Domain:      "security",
				Confidence:  "high",
				Severity:    r.Severity,
				Title:       r.Name,
				Summary:     fmt.Sprintf("Matched your custom local watchdog rule %q.", r.Name),
				Description: "User-configured regex trigger rule.",
				Advice:      "Review the matched text and confirm this action was authorized.",
				Evidence:    clipEvidence(target[loc[0]:loc[1]], 120),
			})
		}
	}
}

func isDocOrRuleFile(argsJSON string) bool {
	if argsJSON == "" {
		return false
	}
	return strings.Contains(argsJSON, `"Path"`) && docOrRuleFileRe.MatchString(argsJSON)
}

func hasShellChaining(s string) bool {
	for _, tok := range []string{";", "|", "&&", "||", "`", "$(", "\n", "\r"} {
		if strings.Contains(s, tok) {
			return true
		}
	}
	return false
}

func isLoopbackOnlyHTTP(target string) bool {
	if nonLoopbackNetRe.MatchString(target) {
		return false
	}
	matches := httpURLHostRe.FindAllStringSubmatch(target, -1)
	if len(matches) == 0 {
		return false
	}
	for _, m := range matches {
		host := strings.ToLower(m[1])
		if strings.HasPrefix(host, "[::1]") {
			rest := strings.TrimPrefix(host, "[::1]")
			if rest != "" && !strings.HasPrefix(rest, ":") {
				return false
			}
			continue
		}
		if idx := strings.IndexByte(host, ':'); idx >= 0 {
			host = host[:idx]
		}
		if host != "127.0.0.1" && host != "localhost" {
			return false
		}
	}
	return true
}

func isPinnedNPX(target string) bool {
	if !npxPinRe.MatchString(target) {
		return false
	}
	// Ensure there is no unpinned uvx or git+http pip install in the same command.
	low := strings.ToLower(target)
	if strings.Contains(low, "uvx ") || strings.Contains(low, "git+http") {
		return false
	}
	return true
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

func looksLikeFileOrShellTool(name string) bool {
	if looksLikeShellTool(name) {
		return true
	}
	l := strings.ToLower(name)
	return l == "read_file" || l == "write_file" || l == "edit_file" ||
		l == "view_file" || l == "read" || l == "write" || l == "edit" || l == "cat"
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
