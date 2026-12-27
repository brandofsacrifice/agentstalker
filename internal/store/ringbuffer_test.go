package store

import (
	"testing"

	"github.com/brandofsacrifice/agentstalker/internal/model"
)

func TestRingBufferBoundsAndQuery(t *testing.T) {
	s := New(5, "0.1.0")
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
