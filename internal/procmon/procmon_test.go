package procmon

import "testing"

func TestClassifyAgentFamily(t *testing.T) {
	cases := map[string]string{
		"antigravity.exe":     "Antigravity",
		"language_server.exe": "Antigravity",
		"grokbot.exe":         "GrokBot",
		"codex.exe":           "Codex",
		"claude.exe":          "Claude Code",
		"ollama.exe":          "Ollama",
		"notepad.exe":         "Other",
	}
	for in, want := range cases {
		if got := ClassifyAgentFamily(in); got != want {
			t.Fatalf("ClassifyAgentFamily(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestComputeCPUPercent(t *testing.T) {
	// 1 core busy for 2s out of 2s on an 8-core machine => 12.5%
	got := ComputeCPUPercent(20_000_000, 2_000_000_000, 8)
	if got != 12.5 {
		t.Fatalf("expected 12.5%%, got %.1f%%", got)
	}
	// Clamped to 100% max
	if clamped := ComputeCPUPercent(999_000_000, 1_000_000_000, 2); clamped != 100 {
		t.Fatalf("expected clamped 100%%, got %.1f%%", clamped)
	}
	// Zero wall delta => 0%
	if z := ComputeCPUPercent(1000, 0, 4); z != 0 {
		t.Fatalf("expected 0%% on zero wall delta, got %.1f%%", z)
	}
}
