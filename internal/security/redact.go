package security

import (
	"regexp"
	"sort"
	"strings"
)

type redactRule struct {
	Type     string
	Pattern  *regexp.Regexp
	Replacer func(match string) string
	Simple   string
}

var redactRules = []redactRule{
	{
		Type:    "PRIVATE_KEY_PEM",
		Pattern: regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		Simple:  "[REDACTED:PRIVATE_KEY_PEM]",
	},
	{
		Type:    "ANTHROPIC_KEY",
		Pattern: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`),
		Simple:  "[REDACTED:ANTHROPIC_KEY]",
	},
	{
		Type:    "OPENAI_KEY",
		Pattern: regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`),
		Simple:  "[REDACTED:OPENAI_KEY]",
	},
	{
		Type:    "GITHUB_TOKEN",
		Pattern: regexp.MustCompile(`\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b`),
		Simple:  "[REDACTED:GITHUB_TOKEN]",
	},
	{
		Type:    "AWS_ACCESS_KEY",
		Pattern: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		Simple:  "[REDACTED:AWS_ACCESS_KEY]",
	},
	{
		Type:    "GOOGLE_API_KEY",
		Pattern: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35,45}\b`),
		Simple:  "[REDACTED:GOOGLE_API_KEY]",
	},
	{
		Type:    "SLACK_TOKEN",
		Pattern: regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
		Simple:  "[REDACTED:SLACK_TOKEN]",
	},
	{
		Type:    "DISCORD_TOKEN",
		Pattern: regexp.MustCompile(`\b[MN][A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}\b`),
		Simple:  "[REDACTED:DISCORD_TOKEN]",
	},
	{
		Type:    "JWT_TOKEN",
		Pattern: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
		Simple:  "[REDACTED:JWT_TOKEN]",
	},
	{
		Type:    "BEARER_HEADER",
		Pattern: regexp.MustCompile(`(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._~+/=-]{12,}`),
		Simple:  "${1}[REDACTED:BEARER_HEADER]",
	},
	{
		Type:    "URL_CREDENTIALS",
		Pattern: regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^/\s:@]{1,64}:)([^@\s/]{4,})(@)`),
		Simple:  "${1}[REDACTED:URL_CREDENTIALS]${3}",
	},
	{
		Type:    "WEBHOOK_URL",
		Pattern: regexp.MustCompile(`(?i)https://(?:discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+|hooks\.slack\.com/services/[A-Za-z0-9/_-]+)`),
		Simple:  "[REDACTED:WEBHOOK_URL]",
	},
	{
		Type:    "GENERIC_SECRET",
		Pattern: regexp.MustCompile(`(?i)((?:api[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|refresh[_-]?token|secret[_-]?key|password|passwd|private[_-]?key|x-api-key)\s*[:=]\s*["']?)([A-Za-z0-9_/+.\-]{12,})(["']?)`),
		Replacer: func(match string) string {
			return match
		},
	},
}

var genericSecretRe = regexp.MustCompile(`(?i)((?:api[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|refresh[_-]?token|secret[_-]?key|password|passwd|private[_-]?key|x-api-key)\s*["']?\s*[:=]\s*["']?)([A-Za-z0-9_/+.\-]{12,})(["']?)`)

// RedactResult summarizes scrubbing without ever retaining raw secrets.
type RedactResult struct {
	Text  string
	Count int
	Types []string
}

// Redact scrubs known credential patterns from input BEFORE storage, display, or export.
func Redact(input string) RedactResult {
	if input == "" {
		return RedactResult{}
	}
	text := input
	total := 0
	seen := make(map[string]struct{})

	for _, rule := range redactRules {
		if rule.Type == "GENERIC_SECRET" {
			continue
		}
		if !rule.Pattern.MatchString(text) {
			continue
		}
		hits := len(rule.Pattern.FindAllStringIndex(text, -1))
		text = rule.Pattern.ReplaceAllString(text, rule.Simple)
		total += hits
		seen[rule.Type] = struct{}{}
	}

	// Generic key=value / JSON secret fields (skip values already redacted).
	if genericSecretRe.MatchString(text) {
		var localHits int
		text = genericSecretRe.ReplaceAllStringFunc(text, func(m string) string {
			sub := genericSecretRe.FindStringSubmatch(m)
			if len(sub) < 4 {
				return m
			}
			val := sub[2]
			upper := strings.ToUpper(val)
			if strings.Contains(upper, "REDACTED") ||
				strings.HasPrefix(upper, "EXAMPLE") ||
				strings.HasPrefix(upper, "YOUR_") ||
				strings.HasPrefix(upper, "PLACEHOLDER") ||
				strings.HasPrefix(val, "$") ||
				strings.HasPrefix(val, "<") {
				return m
			}
			// Require some mix of chars or length >= 16 to avoid false positives on identifiers like "password_policy_enabled".
			if len(val) < 16 && !hasDigitOrSymbol(val) {
				return m
			}
			localHits++
			return sub[1] + "[REDACTED:GENERIC_SECRET]" + sub[3]
		})
		if localHits > 0 {
			total += localHits
			seen["GENERIC_SECRET"] = struct{}{}
		}
	}

	if total == 0 {
		return RedactResult{Text: text}
	}
	types := make([]string, 0, len(seen))
	for t := range seen {
		types = append(types, t)
	}
	sort.Strings(types)
	return RedactResult{
		Text:  text,
		Count: total,
		Types: types,
	}
}

func hasDigitOrSymbol(s string) bool {
	for _, r := range s {
		if (r >= '0' && r <= '9') || r == '+' || r == '/' || r == '-' || r == '.' {
			return true
		}
	}
	return false
}
