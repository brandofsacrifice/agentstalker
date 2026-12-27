package procmon

import (
	"math"
	"strings"
)

// ClassifyAgentFamily maps a lowercase executable name to its canonical agent family.
func ClassifyAgentFamily(lower string) string {
	switch {
	case strings.Contains(lower, "antigravity") || strings.Contains(lower, "language_server"):
		return "Antigravity"
	case strings.Contains(lower, "grok"):
		return "GrokBot"
	case strings.Contains(lower, "codex"):
		return "Codex"
	case strings.Contains(lower, "claude"):
		return "Claude Code"
	case strings.Contains(lower, "cursor"):
		return "Cursor"
	case strings.Contains(lower, "ollama"):
		return "Ollama"
	case strings.Contains(lower, "lmstudio") || strings.Contains(lower, "lm studio"):
		return "LM Studio"
	case strings.Contains(lower, "hermes"):
		return "Hermes"
	case strings.Contains(lower, "openclaw"):
		return "OpenClaw"
	case strings.Contains(lower, "windsurf"):
		return "Windsurf"
	default:
		return "Other"
	}
}

// ComputeCPUPercent converts a delta of total process CPU time (100ns ticks) over wallElapsedNs
// across numCPU logical processors into a clamped [0, 100] percentage rounded to 1 decimal place.
func ComputeCPUPercent(cpuDelta100ns uint64, wallElapsedNs int64, numCPU int) float64 {
	if wallElapsedNs <= 0 || numCPU <= 0 || cpuDelta100ns == 0 {
		return 0
	}
	cpuNs := float64(cpuDelta100ns) * 100.0
	pct := (cpuNs / (float64(wallElapsedNs) * float64(numCPU))) * 100.0
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return math.Round(pct*10) / 10
}
