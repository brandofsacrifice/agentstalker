package ui

import (
	"fmt"
	"time"

	"github.com/brandofsacrifice/nulliris/internal/model"
	"github.com/brandofsacrifice/nulliris/internal/security"
)

const (
	alertFreshness = 2 * time.Minute  // older events are history loaded at startup, not news
	alertInterval  = 10 * time.Second // at most one notification per interval
	alertMaxSeen   = 5000
)

// alertGate decides when critical findings are worth a desktop notification: once per finding,
// only for fresh activity, and batched so a burst cannot flood the desktop.
type alertGate struct {
	resolved func(findingID string) bool
	seen     map[string]bool
	pending  []model.Event
	last     time.Time
}

func (g *alertGate) next(events []model.Event, now time.Time) (title, body string, ok bool) {
	if g.seen == nil || len(g.seen) > alertMaxSeen {
		g.seen = make(map[string]bool)
	}
	for _, ev := range events {
		if ev.RiskLevel != model.RiskCritical || ev.FindingID == "" || g.seen[ev.FindingID] {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, ev.Timestamp); err == nil && now.Sub(t) > alertFreshness {
			continue
		}
		g.seen[ev.FindingID] = true
		if g.resolved == nil || !g.resolved(ev.FindingID) {
			g.pending = append(g.pending, ev)
		}
	}
	if len(g.pending) == 0 || now.Sub(g.last) < alertInterval {
		return "", "", false
	}
	batch := g.pending
	g.pending, g.last = nil, now

	ev := batch[len(batch)-1]
	title = "Critical finding"
	if len(ev.RiskRules) > 0 {
		title = ev.RiskRules[0].Title
	}
	if len(batch) > 1 {
		title = fmt.Sprintf("%d critical findings", len(batch))
	}
	what := ev.Command
	if what == "" {
		what = ev.Title
	}
	return title, security.ClipUTF8(ev.AgentType+" · "+ev.SessionTitle, 80) + "\n" + security.ClipUTF8(what, 150), true
}
