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
			input:    "export OPENAI=sk-proj-Z9xK7mP2qR4vT8nL1wY6cH3jF5bD0sA2eG7u",
			wantType: "OPENAI_KEY",
			mustHide: "Z9xK7mP2qR4vT8nL",
		},
		{
			name:     "anthropic key",
			input:    "key=sk-ant-api03-K8nP2xR9vL4qT7mW1yC6jH3fB5dS0aZ2e",
			wantType: "ANTHROPIC_KEY",
			mustHide: "K8nP2xR9vL4qT7mW",
		},
		{
			name:     "github token",
			input:    "token ghp_Q7mK9xR2vL4nP8wT1yC6jH3fB5dS0aZ2eG4u",
			wantType: "GITHUB_TOKEN",
			mustHide: "Q7mK9xR2vL4nP8wT",
		},
		{
			name:     "aws key",
			input:    "AWS=AKIAZ9XK7MP2QR4VT8NL",
			wantType: "AWS_ACCESS_KEY",
			mustHide: "AKIAZ9XK7MP2QR4VT8NL",
		},
		{
			name:     "aws secret key",
			input:    "aws_secret_access_key=" + "wJalrXUtnFEMI" + "/K7MDENG/bPxRfiCYz9XK7MP2QR",
			wantType: "AWS_SECRET_KEY",
			mustHide: "wJalrXUtnFEMI/K7MDENG",
		},
		{
			name:     "stripe live key",
			input:    "STRIPE_KEY=" + "sk" + "_live_" + "Q7mK9xR2vL4nP8wT1yC6jH3fB5dS0aZ2",
			wantType: "STRIPE_KEY",
			mustHide: "Q7mK9xR2vL4nP8wT",
		},
		{
			name:     "huggingface token",
			input:    "HF_TOKEN=" + "hf" + "_" + "Q7mK9xR2vL4nP8wT1yC6jH3fB5dS0aZ2eG",
			wantType: "HUGGINGFACE_TOKEN",
			mustHide: "Q7mK9xR2vL4nP8wT",
		},
		{
			name:     "google api key",
			input:    "gkey=AIzaSyB9xK7mP2qR4vT8nL1wY6cH3jF5bD0sA2eG7",
			wantType: "GOOGLE_API_KEY",
			mustHide: "B9xK7mP2qR4vT8nL",
		},
		{
			name:     "bearer header",
			input:    "Authorization: Bearer Q7mK9xR2vL4nP8wT1yC6jH3fB",
			wantType: "BEARER_HEADER",
			mustHide: "Q7mK9xR2vL4nP8wT1yC6jH3fB",
		},
		{
			name:     "jwt token",
			input:    "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI5ODc2NTQzMjEwIn0.Q7mK9xR2vL4nP8wT1yC6jH3fB5dS0aZ2",
			wantType: "JWT_TOKEN",
			mustHide: "eyJhbGciOiJIUzI1NiJ9",
		},
		{
			name:     "url credentials",
			input:    "postgres://admin:Q9xK7mP2rT8!@db.local:5432/app",
			wantType: "URL_CREDENTIALS",
			mustHide: "Q9xK7mP2rT8",
		},
		{
			name:     "pem private key",
			input:    "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQE...\n-----END RSA PRIVATE KEY-----",
			wantType: "PRIVATE_KEY_PEM",
			mustHide: "MIIEowIBAAKCAQE",
		},
		{
			name:     "discord webhook",
			input:    "POST https://discord.com/api/webhooks/987654321098765432/Q7mK9xR2vL4nP8wT1yC6jH3fB5dS0aZ2eG4u",
			wantType: "WEBHOOK_URL",
			mustHide: "Q7mK9xR2vL4nP8wT1yC6jH3fB",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Redact(tc.input)
			if res.Count == 0 {
				t.Fatalf("expected real redaction hit for %s, got 0 (synthetic=%v)", tc.name, res.Synthetic)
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

func TestRedactNoFalsePositivesAndFixtures(t *testing.T) {
	// Pure code identifiers and placeholders must not fire
	input := "password_policy_enabled=true and api_key=YOUR_API_KEY_HERE and $TOKEN_VALUE and sign(msg, private_key=validator_key_hex)"
	res := Redact(input)
	if res.Count != 0 {
		t.Fatalf("expected 0 false positives, got %d (%v): %s", res.Count, res.Types, res.Text)
	}

	// Synthetic unit-test fixtures are tagged [TEST_FIXTURE:...] and do NOT inflate real leak counts
	fix := "echo sk-proj-1234567890abcdefghijklmnopqrstuvwxyz"
	fres := Redact(fix)
	if fres.Count != 0 || !fres.Synthetic {
		t.Fatalf("expected synthetic fixture classification (count=0, synthetic=true), got count=%d synthetic=%v text=%s", fres.Count, fres.Synthetic, fres.Text)
	}
}

func TestRedactIdempotent(t *testing.T) {
	first := Redact("postgres://admin:Q9xK7mP2rT8!@db.local:5432/app Authorization: Bearer Q7mK9xR2vL4nP8wT1yC6jH3fB aws_secret_access_key=" + "wJalrXUtnFEMI" + "/K7MDENG/bPxRfiCYz9XK7MP2QR")
	if first.Count != 3 {
		t.Fatalf("expected 3 hits on first pass, got %d (%v)", first.Count, first.Types)
	}
	second := Redact(first.Text)
	if second.Count != 0 || second.Synthetic {
		t.Fatalf("expected 0 hits on second pass (idempotent), got count=%d syn=%v text=%s", second.Count, second.Synthetic, second.Text)
	}
}
