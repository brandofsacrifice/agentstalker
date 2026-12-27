package store

import (
	"testing"

	"github.com/brandofsacrifice/agentstalker/internal/model"
)

func TestRingBufferBoundsAndQuery(t *testing.T) {
	s := New(5, "0.2.0")
	defer s.Close()

	for i := 1; i <= 8; i++ {
		kind := model.KindAction
		risk := model.RiskInfo
		if i%2 == 0 {
			kind = model.KindExec
			risk = model.RiskHigh
		}
		s.Append(model.Event{
			AgentType:    "antigravity",
			SessionID:    "sess-1",
			SessionTitle: "Test Session",
			Kind:         kind,
			Title:        "event",
			Command:      "git status",
			RiskLevel:    risk,
		})
	}

	if got := s.TotalStored(); got != 5 {
		t.Fatalf("expected ring buffer cap 5, got %d", got)
	}
	res := s.QueryEvents(model.EventFilter{MinRisk: model.RiskHigh, Limit: 20}, true)
	if len(res) != 3 { // IDs 8, 6, 4
		t.Fatalf("expected 3 high-risk events, got %d", len(res))
	}
	if res[0].ID != 8 || res[2].ID != 4 {
		t.Fatalf("unexpected ordering: %+v", []uint64{res[0].ID, res[1].ID, res[2].ID})
	}
}

func TestExactRiskDomainAndRedactionHits(t *testing.T) {
	s := New(20, "0.2.0")
	defer s.Close()

	s.Append(model.Event{
		AgentType:     "codex",
		SessionID:     "s1",
		SessionTitle:  "Sess 1",
		Kind:          model.KindExec,
		Title:         "crit cmd",
		RiskLevel:     model.RiskCritical,
		RiskRules:     []model.RiskMatch{{RuleID: "EXEC-001", Domain: "security", Severity: model.RiskCritical}},
		RedactedCount: 1,
		RedactedTypes: []string{"OPENAI_KEY"},
		SourcePath:    `C:\demo\rollout.jsonl`,
	})
	s.Append(model.Event{
		AgentType:    "grokbot",
		SessionID:    "gb",
		SessionTitle: "GrokBot",
		Kind:         model.KindLog,
		Title:        "perm denied",
		RiskLevel:    model.RiskWarn,
		RiskRules:    []model.RiskMatch{{RuleID: "ERR-002", Domain: "operational", Severity: model.RiskWarn}},
	})

	exactCrit := s.QueryEvents(model.EventFilter{ExactRisk: model.RiskCritical, Limit: 10}, true)
	if len(exactCrit) != 1 || exactCrit[0].RiskLevel != model.RiskCritical {
		t.Fatalf("expected 1 exact critical event, got %+v", exactCrit)
	}
	secOnly := s.QueryEvents(model.EventFilter{Domain: "security", Limit: 10}, true)
	if len(secOnly) != 1 || secOnly[0].AgentType != "codex" {
		t.Fatalf("expected 1 security-domain event, got %+v", secOnly)
	}
	opOnly := s.QueryEvents(model.EventFilter{Domain: "operational", Limit: 10}, true)
	if len(opOnly) != 1 || opOnly[0].AgentType != "grokbot" {
		t.Fatalf("expected 1 operational-domain event, got %+v", opOnly)
	}
	posture := s.Posture()
	if posture.SecurityAlertsBySeverity["critical"] != 1 || posture.OperationalAlertsTotal != 1 {
		t.Fatalf("unexpected posture counters: sec=%+v op=%d", posture.SecurityAlertsBySeverity, posture.OperationalAlertsTotal)
	}
	if len(posture.RedactionHits) != 1 || posture.RedactionHits[0].RuleType != "OPENAI_KEY" {
		t.Fatalf("expected 1 redaction hit provenance record, got %+v", posture.RedactionHits)
	}
	if len(posture.DetectorCatalog) < 10 {
		t.Fatalf("expected armed detector catalog, got %d entries", len(posture.DetectorCatalog))
	}
}
