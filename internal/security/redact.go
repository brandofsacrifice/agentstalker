package security

import (
	"math"
	"regexp"
	"sort"
	"strings"

	"github.com/brandofsacrifice/agentstalker/internal/model"
)

var detectorCatalog = []model.DetectorInfo{
	{Type: "PRIVATE_KEY_PEM", Label: "PEM Private Key", Description: "SSH/TLS RSA, EC, or OpenSSH private key blocks"},
	{Type: "ANTHROPIC_KEY", Label: "Anthropic API Key", Description: "Matches sk-ant-... API secret keys"},
	{Type: "OPENAI_KEY", Label: "OpenAI API Key", Description: "Matches sk-... and sk-proj-... secret keys"},
	{Type: "GITHUB_TOKEN", Label: "GitHub Token", Description: "Matches ghp_/gho_/ghu_/ghs_/ghr_ and github_pat_ tokens"},
	{Type: "AWS_ACCESS_KEY", Label: "AWS Access Key ID", Description: "Matches AKIA/ASIA 20-character IAM key prefixes"},
	{Type: "AWS_SECRET_KEY", Label: "AWS Secret Access Key", Description: "Matches aws_secret_access_key 40-char secret values"},
	{Type: "STRIPE_KEY", Label: "Stripe API Key", Description: "Matches sk_live_/rk_live_/sk_test_/rk_test_ API keys"},
	{Type: "HUGGINGFACE_TOKEN", Label: "Hugging Face Token", Description: "Matches hf_... Hugging Face access tokens"},
	{Type: "GOOGLE_API_KEY", Label: "Google API Key", Description: "Matches AIza... Google Cloud/AI keys"},
	{Type: "SLACK_TOKEN", Label: "Slack Token", Description: "Matches xoxb-/xoxp-/xoxa- workspace tokens"},
	{Type: "DISCORD_TOKEN", Label: "Discord Bot Token", Description: "Matches 3-segment base64 Discord bot tokens"},
	{Type: "JWT_TOKEN", Label: "JWT Session Token", Description: "Matches 3-segment eyJ... signed bearer tokens"},
	{Type: "BEARER_HEADER", Label: "Bearer Auth Header", Description: "Matches Authorization: Bearer <secret> headers"},
	{Type: "URL_CREDENTIALS", Label: "URL Password", Description: "Matches user:password@ credentials inside URLs"},
	{Type: "WEBHOOK_URL", Label: "Webhook Secret URL", Description: "Matches Discord and Slack incoming webhook URLs"},
	{Type: "GENERIC_SECRET", Label: "Generic Secret Assignment", Description: "High-entropy api_key/token/password/secret key=value pairs"},
}

var detectorLabels = func() map[string]string {
	m := make(map[string]string, len(detectorCatalog))
	for _, d := range detectorCatalog {
		m[d.Type] = d.Label
	}
	return m
}()

// DetectorCatalog returns metadata for all armed secret-redaction detectors.
func DetectorCatalog() []model.DetectorInfo {
	out := make([]model.DetectorInfo, len(detectorCatalog))
	copy(out, detectorCatalog)
	return out
}

// DetectorLabel returns a friendly label for a detector rule type.
func DetectorLabel(ruleType string) string {
	if lbl, ok := detectorLabels[ruleType]; ok {
		return lbl
	}
	return ruleType
}

type redactRule struct {
	Type    string
	Pattern *regexp.Regexp
	Simple  string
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
		Type:    "AWS_SECRET_KEY",
		Pattern: regexp.MustCompile(`(?i)((?:aws_secret_access_key|aws_secret_key|secret_access_key)\s*["']?\s*[:=]\s*["']?)([A-Za-z0-9/+=]{40})(["']?)`),
		Simple:  "${1}[REDACTED:AWS_SECRET_KEY]${3}",
	},
	{
		Type:    "STRIPE_KEY",
		Pattern: regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b`),
		Simple:  "[REDACTED:STRIPE_KEY]",
	},
	{
		Type:    "HUGGINGFACE_TOKEN",
		Pattern: regexp.MustCompile(`\bhf_[A-Za-z0-9]{25,}\b`),
		Simple:  "[REDACTED:HUGGINGFACE_TOKEN]",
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
}

var (
	genericSecretRe = regexp.MustCompile(`(?i)((?:api[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|refresh[_-]?token|secret[_-]?key|password|passwd|private[_-]?key|x-api-key)\s*["']?\s*[:=]\s*["']?)([A-Za-z0-9_/+.\-]{12,})(["']?)`)
	identSnakeRe    = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]*_[a-zA-Z0-9_]+$`)
)

// RedactResult summarizes scrubbing without ever retaining raw secrets.
type RedactResult struct {
	Text      string
	Count     int
	Types     []string
	Synthetic bool // true if ALL matched tokens looked like obvious test/demo fixtures
}

// Redact scrubs known credential patterns from input BEFORE storage, display, or export.
func Redact(input string) RedactResult {
	if input == "" {
		return RedactResult{}
	}
	text := input
	realCount := 0
	synCount := 0
	seen := make(map[string]struct{})

	for _, rule := range redactRules {
		if !rule.Pattern.MatchString(text) {
			continue
		}
		text = rule.Pattern.ReplaceAllStringFunc(text, func(m string) string {
			syn := isSyntheticFixture(m)
			if rule.Type == "BEARER_HEADER" || rule.Type == "URL_CREDENTIALS" || rule.Type == "AWS_SECRET_KEY" {
				sub := rule.Pattern.FindStringSubmatch(m)
				if len(sub) >= 3 {
					val := sub[2]
					upperVal := strings.ToUpper(val)
					if strings.Contains(upperVal, "REDACTED") ||
						strings.Contains(upperVal, "TEST_FIXTURE") ||
						strings.Contains(upperVal, "SCRUBBED_BY_USER") {
						return m
					}
					syn = isSyntheticFixture(val)
					tag := "[REDACTED:" + rule.Type + "]"
					if syn {
						tag = "[TEST_FIXTURE:" + rule.Type + "]"
						synCount++
					} else {
						realCount++
						seen[rule.Type] = struct{}{}
					}
					if (rule.Type == "URL_CREDENTIALS" || rule.Type == "AWS_SECRET_KEY") && len(sub) >= 4 {
						return sub[1] + tag + sub[3]
					}
					return sub[1] + tag
				}
			}
			if syn {
				synCount++
				return "[TEST_FIXTURE:" + rule.Type + "]"
			}
			realCount++
			seen[rule.Type] = struct{}{}
			return rule.Simple
		})
	}

	// Generic key=value / JSON secret fields with entropy + identifier rejection.
	if genericSecretRe.MatchString(text) {
		text = genericSecretRe.ReplaceAllStringFunc(text, func(m string) string {
			sub := genericSecretRe.FindStringSubmatch(m)
			if len(sub) < 4 {
				return m
			}
			val := sub[2]
			upper := strings.ToUpper(val)
			if strings.Contains(upper, "REDACTED") ||
				strings.Contains(upper, "TEST_FIXTURE") ||
				strings.HasPrefix(upper, "EXAMPLE") ||
				strings.HasPrefix(upper, "YOUR_") ||
				strings.HasPrefix(upper, "PLACEHOLDER") ||
				strings.HasPrefix(val, "$") ||
				strings.HasPrefix(val, "<") {
				return m
			}
			// Reject pure code identifiers like validator_key_hex or password_policy_enabled.
			if identSnakeRe.MatchString(val) && !hasDigit(val) {
				return m
			}
			// Require high Shannon entropy OR strong length with digits to avoid variable-name FPs.
			if shannonEntropy(val) < 3.25 && !(len(val) >= 16 && hasDigit(val)) {
				return m
			}
			if isSyntheticFixture(val) {
				synCount++
				return sub[1] + "[TEST_FIXTURE:GENERIC_SECRET]" + sub[3]
			}
			realCount++
			seen["GENERIC_SECRET"] = struct{}{}
			return sub[1] + "[REDACTED:GENERIC_SECRET]" + sub[3]
		})
	}

	if realCount == 0 && synCount == 0 {
		return RedactResult{Text: text}
	}
	if realCount == 0 && synCount > 0 {
		return RedactResult{Text: text, Count: 0, Synthetic: true}
	}
	types := make([]string, 0, len(seen))
	for t := range seen {
		types = append(types, t)
	}
	sort.Strings(types)
	return RedactResult{
		Text:  text,
		Count: realCount,
		Types: types,
	}
}

func isSyntheticFixture(s string) bool {
	l := strings.ToLower(s)
	for _, needle := range []string{"1234567890", "abcdefghij", "demofake", "fakekey", "example", "placeholder", "00000000", "xxxxxxxx"} {
		if strings.Contains(l, needle) {
			return true
		}
	}
	return false
}

func hasDigit(s string) bool {
	for _, r := range s {
		if r >= '0' && r <= '9' {
			return true
		}
	}
	return false
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[rune]int)
	var total float64
	for _, r := range s {
		freq[r]++
		total++
	}
	var ent float64
	for _, c := range freq {
		p := float64(c) / total
		ent -= p * math.Log2(p)
	}
	return ent
}
