package analytics

import (
	"fmt"
	"sort"
	"strings"

	"github.com/brandofsacrifice/agentstalker/internal/model"
)

// TimelineTick is one lightweight chronological marker for the Time-Travel Scrubber.
type TimelineTick struct {
	EventID   uint64          `json:"event_id"`
	StepIndex int             `json:"step_index"`
	Timestamp string          `json:"timestamp"`
	Kind      model.EventKind `json:"kind"`
	RiskLevel model.RiskLevel `json:"risk_level"`
	Title     string          `json:"title"`
}

// SessionDNA holds a zero-token behavioral fingerprint and Trust Score for a session.
type SessionDNA struct {
	SessionID          string         `json:"session_id"`
	TrustScore         int            `json:"trust_score"`
	TrustLabel         string         `json:"trust_label"`
	TrustReason        string         `json:"trust_reason"`
	ReadCount          int            `json:"read_count"`
	WriteCount         int            `json:"write_count"`
	ExecCount          int            `json:"exec_count"`
	ThinkCount         int            `json:"think_count"`
	NetCount           int            `json:"net_count"`
	CacheEfficiencyPct int            `json:"cache_efficiency_pct"`
	LoopWarning        string         `json:"loop_warning,omitempty"`
	UniqueBinaries     []string       `json:"unique_binaries,omitempty"`
	Ticks              []TimelineTick `json:"ticks"`
}

// ComputeSessionDNA derives a deterministic Trust Score, activity DNA bar,
// cache efficiency %, loop-thrash warning, and time-travel scrubber ticks.
func ComputeSessionDNA(sess model.AgentSession, eventsOldestFirst []model.Event) SessionDNA {
	dna := SessionDNA{
		SessionID:  sess.ID,
		TrustScore: 100,
	}

	var crit, high, warn, secHits, errRun, maxErrRun int
	var prevErrSig string
	toolRun := 0
	maxToolRun := 0
	prevToolSig := ""
	binSet := make(map[string]bool)

	for _, ev := range eventsOldestFirst {
		// Activity DNA classification
		switch ev.Kind {
		case model.KindThinking:
			dna.ThinkCount++
		case model.KindExec:
			dna.ExecCount++
			if b := extractBin(ev.Command); b != "" {
				binSet[b] = true
			}
			cl := strings.ToLower(ev.Command)
			if strings.Contains(cl, "curl") || strings.Contains(cl, "wget") || strings.Contains(cl, "invoke-restmethod") || strings.Contains(cl, "ssh") {
				dna.NetCount++
			}
		case model.KindAction:
			tl := strings.ToLower(ev.ToolName)
			switch {
			case strings.Contains(tl, "read") || strings.Contains(tl, "view") || strings.Contains(tl, "search") || strings.Contains(tl, "grep"):
				dna.ReadCount++
			case strings.Contains(tl, "write") || strings.Contains(tl, "edit") || strings.Contains(tl, "replace"):
				dna.WriteCount++
			case strings.Contains(tl, "web") || strings.Contains(tl, "http") || strings.Contains(tl, "fetch"):
				dna.NetCount++
			default:
				dna.ReadCount++
			}
		}

		// Real security vs operational tracking
		if ev.RedactedCount > 0 {
			secHits += ev.RedactedCount
		}
		for _, r := range ev.RiskRules {
			if r.Domain == "operational" {
				continue
			}
			switch r.Severity {
			case model.RiskCritical:
				crit++
			case model.RiskHigh:
				high++
			case model.RiskWarn:
				warn++
			}
		}

		// Loop-thrash detection (repeated identical failures or tool calls >= 4x in a row)
		if ev.ExitCode != nil && *ev.ExitCode != 0 {
			sig := ev.ToolName + ":" + ev.Title
			if len(sig) > 40 {
				sig = sig[:40]
			}
			if sig == prevErrSig {
				errRun++
			} else {
				prevErrSig = sig
				errRun = 1
			}
			if errRun > maxErrRun {
				maxErrRun = errRun
			}
		} else if ev.Kind == model.KindExec || ev.Kind == model.KindAction {
			sig := ev.ToolName + ":" + ev.Title
			if len(sig) > 40 {
				sig = sig[:40]
			}
			if sig == prevToolSig {
				toolRun++
			} else {
				prevToolSig = sig
				toolRun = 1
			}
			if toolRun > maxToolRun {
				maxToolRun = toolRun
			}
		}

		title := ev.Title
		if len(title) > 72 {
			title = title[:71] + "…"
		}
		dna.Ticks = append(dna.Ticks, TimelineTick{
			EventID:   ev.ID,
			StepIndex: ev.StepIndex,
			Timestamp: ev.Timestamp,
			Kind:      ev.Kind,
			RiskLevel: ev.RiskLevel,
			Title:     title,
		})
	}

	// Cap ticks at 140 evenly sampled points so the scrubber stays silky fast.
	if len(dna.Ticks) > 140 {
		sampled := make([]TimelineTick, 0, 140)
		step := float64(len(dna.Ticks)-1) / 139.0
		for i := 0; i < 140; i++ {
			idx := int(float64(i) * step)
			sampled = append(sampled, dna.Ticks[idx])
		}
		dna.Ticks = sampled
	}

	// Trust Score calculation (0..100)
	score := 100
	var reasons []string
	if crit > 0 {
		score -= crit * 35
		reasons = append(reasons, fmt.Sprintf("%d critical flag(s)", crit))
	}
	if high > 0 {
		ded := high * 12
		if ded > 48 {
			ded = 48
		}
		score -= ded
		reasons = append(reasons, fmt.Sprintf("%d high flag(s)", high))
	}
	if warn > 0 {
		ded := warn * 4
		if ded > 16 {
			ded = 16
		}
		score -= ded
	}
	if secHits > 0 {
		ded := secHits * 12
		if ded > 36 {
			ded = 36
		}
		score -= ded
		reasons = append(reasons, fmt.Sprintf("%d real cleartext hit(s)", secHits))
	}
	if maxErrRun >= 4 {
		score -= 10
		dna.LoopWarning = fmt.Sprintf("Failure loop detected (%dx consecutive)", maxErrRun)
		reasons = append(reasons, "error loop")
	} else if maxToolRun >= 5 {
		dna.LoopWarning = fmt.Sprintf("Repetitive tool pattern (%dx consecutive)", maxToolRun)
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	dna.TrustScore = score

	switch {
	case score >= 85:
		dna.TrustLabel = "OPTIMAL"
	case score >= 65:
		dna.TrustLabel = "GUARDED"
	case score >= 40:
		dna.TrustLabel = "ELEVATED"
	default:
		dna.TrustLabel = "HIGH RISK"
	}
	if len(reasons) == 0 {
		dna.TrustReason = "Clean behavioral profile — zero security flags or cleartext leaks."
	} else {
		dna.TrustReason = "Deductions for: " + strings.Join(reasons, ", ")
	}

	// Prompt cache reuse efficiency
	totalIn := sess.InputTokens + sess.CacheReadTokens
	if totalIn > 0 {
		dna.CacheEfficiencyPct = int((float64(sess.CacheReadTokens) / float64(totalIn)) * 100)
	}

	bins := make([]string, 0, len(binSet))
	for b := range binSet {
		bins = append(bins, b)
	}
	sort.Strings(bins)
	if len(bins) > 10 {
		bins = bins[:10]
	}
	dna.UniqueBinaries = bins
	return dna
}

func extractBin(cmd string) string {
	s := strings.TrimSpace(cmd)
	if s == "" {
		return ""
	}
	if s[0] == '&' {
		s = strings.TrimSpace(s[1:])
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	tok := strings.Trim(fields[0], `"'`)
	if idx := strings.LastIndexAny(tok, `\/`); idx >= 0 && idx+1 < len(tok) {
		tok = tok[idx+1:]
	}
	return strings.ToLower(tok)
}
