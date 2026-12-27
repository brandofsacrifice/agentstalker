package security

import (
	"strings"
	"testing"
)

func TestRedactSecrets(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		wantType string
		mustHide string
	}{
		{
			name:     "openai key",
			input:    "export OPENAI=sk-proj-1234567890abcdefghijklmnopqrstuvwxyz",
			wantType: "OPENAI_KEY",
			mustHide: "sk-proj-1234567890",
		},
		{
			name:     "anthropic key",
			input:    "key=sk-ant-api03-1234567890abcdefghijklmnopqrstuvwxyz",
			wantType: "ANTHROPIC_KEY",
			mustHide: "sk-ant-api03-",
		},
		{
			name:     "github token",
			input:    "token ghp_1234567890abcdefghijklmnopqrstuvwxyz",
			wantType: "GITHUB_TOKEN",
			mustHide: "ghp_1234567890",
		},
		{
			name:     "aws key",
			input:    "AWS=AKIAIOSFODNN7EXAMPLE",
			wantType: "AWS_ACCESS_KEY",
			mustHide: "AKIAIOSFODNN7EXAMPLE",
		},
		{
			name:     "google api key",
			input:    "gkey=AIzaSyA1234567890abcdefghijklmnopqrstuvwx",
			wantType: "GOOGLE_API_KEY",
			mustHide: "AIzaSyA1234567890",
		},
		{
			name:     "bearer header",
			input:    "Authorization: Bearer abcdef1234567890xyz",
			wantType: "BEARER_HEADER",
			mustHide: "abcdef1234567890xyz",
		},
		{
			name:     "jwt token",
			input:    "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
			wantType: "JWT_TOKEN",
			mustHide: "eyJhbGciOiJIUzI1NiJ9",
		},
		{
			name:     "url credentials",
			input:    "postgres://admin:supersecret99@db.local:5432/app",
			wantType: "URL_CREDENTIALS",
			mustHide: "supersecret99",
		},
		{
			name:     "pem private key",
			input:    "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQE...\n-----END RSA PRIVATE KEY-----",
			wantType: "PRIVATE_KEY_PEM",
			mustHide: "MIIEowIBAAKCAQE",
		},
		{
			name:     "discord webhook",
			input:    "POST https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz123456",
			wantType: "WEBHOOK_URL",
			mustHide: "abcdefghijklmnopqrstuvwxyz123456",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Redact(tc.input)
			if res.Count == 0 {
				t.Fatalf("expected redaction hit for %s, got 0", tc.name)
			}
			if strings.Contains(res.Text, tc.mustHide) {
				t.Fatalf("raw secret fragment leaked in output: %s", res.Text)
			}
			found := false
			for _, typ := range res.Types {
				if typ == tc.wantType {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected type %s, got %v", tc.wantType, res.Types)
			}
		})
	}
}

func TestRedactNoFalsePositives(t *testing.T) {
	input := "password_policy_enabled=true and api_key=YOUR_API_KEY_HERE and $TOKEN_VALUE"
	res := Redact(input)
	if res.Count != 0 {
		t.Fatalf("expected 0 false positives, got %d (%v): %s", res.Count, res.Types, res.Text)
	}
}
