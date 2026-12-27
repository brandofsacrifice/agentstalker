package adapters

import (
	"strings"
	"testing"

	"github.com/brandofsacrifice/agentstalker/internal/config"
	"github.com/brandofsacrifice/agentstalker/internal/model"
	"github.com/brandofsacrifice/agentstalker/internal/store"
)

func TestBuildSSHArgsHardeningAndHomeExpansion(t *testing.T) {
	src := config.RemoteSource{
		ID:        "remote-vps",
		Name:      "Demo VPS",
		AgentType: "hermes",
		Host:      "agent@vps.example.com",
		Port:      2222,
		Mode:      "file",
		Target:    "~/.agent/logs/agent.log",
		Enabled:   true,
	}
	args, err := BuildSSHArgs(src)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, must := range []string{
		"-T -n",
		"BatchMode=yes",
		"StrictHostKeyChecking=yes",
		"ForwardAgent=no",
		"ForwardX11=no",
		"ClearAllForwardings=yes",
		"PermitLocalCommand=no",
		"-p 2222",
		"-- agent@vps.example.com",
		`"$HOME/"'.agent/logs/agent.log'`,
	} {
		if !strings.Contains(joined, must) {
			t.Fatalf("expected SSH args to contain %q, got: %s", must, joined)
		}
	}

	// Injection defense-in-depth even if config.json was hand-edited.
	bad := src
	bad.Host = "-oProxyCommand=calc.exe"
	if _, err := BuildSSHArgs(bad); err == nil {
		t.Fatalf("expected BuildSSHArgs to reject option injection host")
	}
	bad2 := src
	bad2.Target = "/var/log/a.log;id"
	if _, err := BuildSSHArgs(bad2); err == nil {
		t.Fatalf("expected BuildSSHArgs to reject shell metacharacter target")
	}
}

func TestParseRemoteLineFormatsAndRedaction(t *testing.T) {
	src := config.RemoteSource{
		ID:        "remote-hermes",
		Name:      "Demo Remote",
		AgentType: "hermes",
		Host:      "agent@vps.example.com",
		Mode:      "file",
		Target:    "~/.agent/logs/agent.log",
	}

	// 1. Python structured housekeeping log -> KindSystem
	evSys, ok := ParseRemoteLine(src, 1, "2026-12-27 13:08:31,101 INFO agent_cli.mem_trim: memory trim: reason=housekeeping")
	if !ok || evSys.Kind != model.KindSystem || evSys.SourceLine != 1 {
		t.Fatalf("expected housekeeping KindSystem, got %+v ok=%v", evSys, ok)
	}

	// 2. Python/Hermes ERROR log -> KindAlert
	evErr, ok := ParseRemoteLine(src, 2, "2026-12-27 13:09:00,001 ERROR gateway.run: failed to reach api")
	if !ok || evErr.Kind != model.KindAlert || evErr.ToolName != "gateway.run" {
		t.Fatalf("expected ERROR KindAlert, got %+v ok=%v", evErr, ok)
	}

	// 3. journald JSON
	evJ, ok := ParseRemoteLine(src, 3, `{"MESSAGE":"service started","_SYSTEMD_UNIT":"agent.service","__REALTIME_TIMESTAMP":"1766840000000000","PRIORITY":"6"}`)
	if !ok || evJ.ToolName != "agent.service" || evJ.Title != "service started" {
		t.Fatalf("unexpected journald event: %+v ok=%v", evJ, ok)
	}

	// 4. Generic JSONL with a fake secret -> verify Manager.Ingest redacts it!
	st := store.New(50, "0.12.0")
	defer st.Close()
	mgr := NewManager(st, nil)
	evRaw, ok := ParseRemoteLine(src, 4, `{"kind":"EXEC","tool":"shell","command":"export OPENAI_API_KEY=sk-proj-Z9xK7mP2qR4vT8nL1wY6cH3jF5bD0sA2eG7u","title":"Set key"}`)
	if !ok || evRaw.Kind != model.KindExec {
		t.Fatalf("unexpected JSONL exec event: %+v ok=%v", evRaw, ok)
	}
	mgr.Ingest(evRaw)
	got := st.QueryEvents(model.EventFilter{Limit: 5}, false)
	if len(got) != 1 || strings.Contains(got[0].Command, "Z9xK7mP2qR4vT8nL") || got[0].RedactedCount < 1 {
		t.Fatalf("expected remote secret to be redacted before storage, got: %+v", got)
	}

	// 5. Plain text fallback
	evTxt, ok := ParseRemoteLine(src, 5, "heartbeat ok")
	if !ok || evTxt.Kind != model.KindLog || evTxt.Title != "heartbeat ok" {
		t.Fatalf("unexpected plain text event: %+v ok=%v", evTxt, ok)
	}
}

func TestBuildSSHTestArgsAndRedaction(t *testing.T) {
	src := config.RemoteSource{
		Host:   "agent@vps.example.com",
		Mode:   "file",
		Target: "~/.agent/logs/agent.log",
	}
	args, err := BuildSSHTestArgs(src)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, must := range []string{"BatchMode=yes", "StrictHostKeyChecking=yes", "ForwardAgent=no", "test -r", "agentstalker-ok"} {
		if !strings.Contains(joined, must) {
			t.Fatalf("expected %q in SSH test args: %s", must, joined)
		}
	}
	jSrc := config.RemoteSource{Host: "agent@vps.example.com", Mode: "journald", Target: "my-agent.service"}
	jArgs, err := BuildSSHTestArgs(jSrc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(jArgs, " "), "journalctl -u 'my-agent.service'") {
		t.Fatalf("expected journalctl test command, got: %v", jArgs)
	}
	bad := src
	bad.Host = "-oProxyCommand=id"
	if _, err := BuildSSHTestArgs(bad); err == nil {
		t.Fatalf("expected BuildSSHTestArgs to reject option injection")
	}
}

func TestRemoteSSHReconnectDedup(t *testing.T) {
	ad := NewRemoteSSHAdapter(config.RemoteSource{ID: "remote-dedup"}, nil, nil, nil)
	if ad.shouldSkipReplay("line-a", false) {
		t.Fatalf("initial line-a must not be skipped")
	}
	if ad.shouldSkipReplay("line-b", false) {
		t.Fatalf("initial line-b must not be skipped")
	}
	if !ad.shouldSkipReplay("line-a", true) {
		t.Fatalf("replayed line-a must be skipped on reconnect")
	}
	if !ad.shouldSkipReplay("line-b", true) {
		t.Fatalf("replayed line-b must be skipped on reconnect")
	}
	if ad.shouldSkipReplay("line-c", true) {
		t.Fatalf("new line-c must not be skipped on reconnect")
	}
}
