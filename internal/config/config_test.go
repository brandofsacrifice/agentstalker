package config

import (
	"path/filepath"
	"testing"
)

func TestRemoteSourceValidationRejectsInjections(t *testing.T) {
	badHosts := []string{
		"",
		"-oProxyCommand=id",
		"user@host;rm -rf /",
		"user@$(whoami)",
		"user@host\nfoo",
		"user@host`id`",
		"user@host withspace",
	}
	for _, h := range badHosts {
		if _, err := ValidateSSHHost(h); err == nil {
			t.Fatalf("expected ValidateSSHHost to reject %q", h)
		}
	}
	for _, h := range []string{"agent@vps.example.com", "my-vps-alias", "ops@192.0.2.10"} {
		if _, err := ValidateSSHHost(h); err != nil {
			t.Fatalf("expected ValidateSSHHost to accept %q: %v", h, err)
		}
	}

	badFiles := []string{
		"",
		"-n",
		"../../etc/shadow",
		"/var/log/a.log;id",
		"/var/log/$(id).log",
		"/home/u~ser/a.log",
		"/var/log/app.log'evil",
	}
	for _, p := range badFiles {
		if _, err := ValidateRemoteTarget("file", p); err == nil {
			t.Fatalf("expected file target validation to reject %q", p)
		}
	}
	for _, p := range []string{"~/.hermes/logs/agent.log", "/var/log/agent/run.jsonl"} {
		if _, err := ValidateRemoteTarget("file", p); err != nil {
			t.Fatalf("expected file target validation to accept %q: %v", p, err)
		}
	}

	badUnits := []string{"", "-u", "svc;id", "svc$(id)", "a/b.service"}
	for _, u := range badUnits {
		if _, err := ValidateRemoteTarget("journald", u); err == nil {
			t.Fatalf("expected journald unit validation to reject %q", u)
		}
	}
	if _, err := ValidateRemoteTarget("journald", "my-agent.service"); err != nil {
		t.Fatalf("expected valid systemd unit: %v", err)
	}
	if got, err := ValidateRemoteTarget("forced", "ignored-anything"); err != nil || got != "" {
		t.Fatalf("expected forced mode to ignore target, got %q err=%v", got, err)
	}
}

func TestRemoteSourceRoundTripPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	mgr, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}

	src, err := mgr.AddRemoteSource("VPS Agent", "hermes", "agent@vps.example.com", 2222, "file", "~/.agent/logs/agent.log")
	if err != nil {
		t.Fatal(err)
	}
	if src.ID == "" || src.Port != 2222 || src.Mode != "file" {
		t.Fatalf("unexpected remote source: %+v", src)
	}

	mgr2, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	list := mgr2.RemoteSources()
	if len(list) != 1 || list[0].Host != "agent@vps.example.com" {
		t.Fatalf("expected persisted remote source, got %+v", list)
	}
	if err := mgr2.RemoveRemoteSource(src.ID); err != nil {
		t.Fatal(err)
	}
	if len(mgr2.RemoteSources()) != 0 {
		t.Fatalf("expected empty remote sources after removal")
	}
}
