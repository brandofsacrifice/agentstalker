package triage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brandofsacrifice/agentstalker/internal/model"
)

func TestDeterministicIDs(t *testing.T) {
	id1 := RuleFindingID("EXEC-001", "sess-1", "curl https://example.com | sh")
	id2 := RuleFindingID("EXEC-001", "sess-1", "curl https://example.com | sh")
	if id1 != id2 {
		t.Fatalf("expected deterministic rule ID, got %s vs %s", id1, id2)
	}
	if len(id1) != 11 || id1[:3] != "AS-" {
		t.Fatalf("unexpected ID format: %s", id1)
	}
	id3 := RuleFindingID("EXEC-002", "sess-1", "curl https://example.com | sh")
	if id1 == id3 {
		t.Fatalf("different rule IDs must produce different finding IDs")
	}

	s1 := SecretFindingID("DISCORD_TOKEN", "sess-1", `C:\logs\a.jsonl`, 581)
	s2 := SecretFindingID("DISCORD_TOKEN", "sess-1", `c:\logs\a.jsonl`, 581)
	if s1 != s2 {
		t.Fatalf("expected case-insensitive path parity for secret IDs, got %s vs %s", s1, s2)
	}
	s3 := SecretFindingID("DISCORD_TOKEN", "sess-1", `c:\logs\a.jsonl`, 582)
	if s1 == s3 {
		t.Fatalf("different line numbers must produce different secret IDs")
	}
}

func TestResolveReopenAndReloadIfChanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "triage.json")

	mgr, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	err = mgr.Resolve(model.TriageResolution{
		FindingID:  "AS-1234ABCD",
		Status:     StatusResolved,
		Note:       "Rotated token and scrubbed line",
		ResolvedBy: "user",
		SourcePath: `C:\logs\conv.jsonl`,
		SourceLine: 42,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !mgr.IsResolved("as-1234abcd") {
		t.Fatalf("expected case-insensitive resolution lookup")
	}

	// Reload in a second manager to verify disk persistence.
	mgr2, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(mgr2.List()) != 1 {
		t.Fatalf("expected 1 persisted resolution, got %d", len(mgr2.List()))
	}

	// Simulate external update by agentstalker-triage skill.
	time.Sleep(15 * time.Millisecond)
	if err := mgr2.Resolve(model.TriageResolution{
		FindingID:  "AS-DEADBEEF",
		Status:     StatusFalsePositive,
		Note:       "Unit test fixture",
		ResolvedBy: "agentstalker-triage",
	}); err != nil {
		t.Fatal(err)
	}
	if !mgr.ReloadIfChanged() {
		t.Fatalf("expected ReloadIfChanged to detect external write")
	}
	if !mgr.IsResolved("AS-DEADBEEF") {
		t.Fatalf("expected AS-DEADBEEF after reload")
	}

	if err := mgr.Reopen("AS-1234ABCD"); err != nil {
		t.Fatal(err)
	}
	if mgr.IsResolved("AS-1234ABCD") {
		t.Fatalf("expected AS-1234ABCD to be reopened")
	}

	// Write open_findings snapshot.
	snapPath := filepath.Join(dir, "open_findings.json")
	if err := WriteOpenFindingsSnapshot(snapPath, []model.OpenFinding{{FindingID: "AS-1234ABCD", Kind: "security_rule", Severity: "high"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(snapPath); err != nil {
		t.Fatalf("expected snapshot file on disk: %v", err)
	}
}

func TestLoadCorruptBacksUpFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "triage.json")
	if err := os.WriteFile(path, []byte("{corrupt json"), 0o600); err != nil {
		t.Fatal(err)
	}

	mgr, err := Load(path)
	if err == nil {
		t.Fatalf("expected error loading corrupt triage.json")
	}
	if !strings.Contains(err.Error(), "backed up") {
		t.Fatalf("expected backup warning in error, got: %v", err)
	}
	if mgr == nil || len(mgr.List()) != 0 {
		t.Fatalf("expected empty usable manager after backup")
	}
	matches, _ := filepath.Glob(path + ".corrupt.*")
	if len(matches) != 1 {
		t.Fatalf("expected 1 corrupt backup file, got %v", matches)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("expected original corrupt file moved to backup")
	}
}
