package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/brandofsacrifice/nulliris/internal/model"
)

func TestAlertGate(t *testing.T) {
	now := time.Now()
	ev := func(id string, risk model.RiskLevel, age time.Duration) model.Event {
		return model.Event{FindingID: id, RiskLevel: risk, AgentType: "claude", Command: "cmd-" + id,
			Timestamp: now.Add(-age).UTC().Format(time.RFC3339Nano),
			RiskRules: []model.RiskMatch{{Title: "Rule " + id}}}
	}
	g := alertGate{resolved: func(id string) bool { return id == "done" }}
	fires := func(at time.Duration, evs ...model.Event) string {
		title, _, ok := g.next(evs, now.Add(at))
		if !ok {
			return ""
		}
		return title
	}
	if got := fires(0, ev("old", model.RiskCritical, time.Hour), ev("h", model.RiskHigh, 0), ev("done", model.RiskCritical, 0)); got != "" {
		t.Fatalf("history, non-critical or resolved event alerted: %q", got)
	}
	if got := fires(0, ev("a", model.RiskCritical, 0)); got != "Rule a" {
		t.Fatalf("got %q", got)
	}
	if got := fires(time.Second, ev("a", model.RiskCritical, 0), ev("b", model.RiskCritical, 0), ev("c", model.RiskCritical, 0)); got != "" {
		t.Fatalf("rate limit ignored: %q", got)
	}
	if got := fires(11 * time.Second); !strings.HasPrefix(got, "2 critical") {
		t.Fatalf("held alerts lost or repeated: %q", got)
	}
	if got := fires(30*time.Second, ev("b", model.RiskCritical, 0)); got != "" {
		t.Fatalf("same finding alerted twice: %q", got)
	}
}
