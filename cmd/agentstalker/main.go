package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/brandofsacrifice/agentstalker/internal/adapters"
	"github.com/brandofsacrifice/agentstalker/internal/config"
	"github.com/brandofsacrifice/agentstalker/internal/model"
	"github.com/brandofsacrifice/agentstalker/internal/procmon"
	"github.com/brandofsacrifice/agentstalker/internal/store"
	"github.com/brandofsacrifice/agentstalker/internal/ui"
)

const version = "0.9.0"

func main() {
	devMode := flag.Bool("dev", false, "Enable WebView2 DevTools for local UI debugging")
	demoMode := flag.Bool("demo", false, "Populate synthetic showcase events (great for screenshots/testing)")
	selfCheck := flag.Bool("self-check", false, "Run read-only local discovery + process radar headlessly and print summary")
	showVersion := flag.Bool("version", false, "Print version and security architecture info")
	flag.Parse()

	if *showVersion {
		fmt.Printf("AgentStalker v%s (pure-Go, air-gapped, zero-token, 0 listening ports)\n", version)
		return
	}

	cfgPath, _ := config.DefaultPath()
	cfgMgr, err := config.Load(cfgPath)
	if err != nil {
		// Fall back cleanly to in-memory empty config rather than crashing.
		cfgMgr, _ = config.Load("")
	}

	st := store.New(store.DefaultCapacity, version)
	defer st.Close()

	mgr := adapters.NewManager(st, cfgMgr)
	defer mgr.Stop()

	if *demoMode {
		adapters.SeedDemo(mgr)
	}

	if *selfCheck {
		_, styleHash, scriptHash, hErr := ui.BuildHardenedHTML()
		if hErr != nil {
			fmt.Fprintf(os.Stderr, "embed check failed: %v\n", hErr)
			os.Exit(1)
		}
		if !*demoMode {
			mgr.ScanOnce()
		}
		procs, _ := procmon.Snapshot()
		st.SetProcesses(procs)
		time.Sleep(150 * time.Millisecond)

		counts := st.Counts()
		posture := st.Posture()
		sessions := st.Sessions()
		fmt.Println("=== AgentStalker Self-Check ===")
		fmt.Printf("version=%s\n", version)
		fmt.Printf("listening_ports=%d (air-gapped COM IPC only)\n", posture.ListeningPorts)
		fmt.Printf("csp_style_hash=%s\n", styleHash)
		fmt.Printf("csp_script_hash=%s\n", scriptHash)
		fmt.Printf("sessions_discovered=%d\n", len(sessions))
		fmt.Printf("events_total=%d (actions=%d exec=%d thinking=%d logs=%d alerts=%d)\n",
			counts.Total, counts.Actions, counts.Exec, counts.Thinking, counts.Logs, counts.Alerts)
		fmt.Printf("security_flags=critical:%d high:%d warn:%d\n",
			posture.SecurityAlertsBySeverity["critical"], posture.SecurityAlertsBySeverity["high"], posture.SecurityAlertsBySeverity["warn"])
		fmt.Printf("operational_warns=%d\n", posture.OperationalAlertsTotal)
		fmt.Printf("cleartext_hits_in_source_logs=%d\n", posture.SecretsRedactedTotal)
		fmt.Printf("agent_processes_detected=%d\n", len(procs))
		for _, src := range st.Sources() {
			fmt.Printf("source=%s status=%s files=%d events=%d\n", src.Name, src.Status, src.FilesTracked, src.EventsEmitted)
		}
		return
	}

	// Start read-only process radar (zero shell spawning).
	radar := procmon.New(
		st.SetProcesses,
		func(p model.ProcessInfo, parentName string) {
			if *demoMode {
				return
			}
			mgr.Ingest(model.Event{
				AgentType:    "custom",
				SessionID:    "procmon-radar",
				SessionTitle: "OS Executable Radar",
				Kind:         model.KindSystem,
				ToolName:     "procmon",
				Title:        fmt.Sprintf("Spawned %s (PID %d) under %s", p.Name, p.PID, parentName),
				Body:         fmt.Sprintf("category=%s memory_mb=%.1f ppid=%d", p.Category, p.MemoryMB, p.PPID),
			})
		},
	)
	radar.SetResourceCallback(st.SetAgentResources)
	radar.Start()
	defer radar.Stop()

	if !*demoMode {
		mgr.Start()
	}

	err = ui.Run(ui.HostOptions{
		Title:           "AgentStalker — Zero-Token Local Agent HUD",
		DevToolsEnabled: *devMode,
		DemoMode:        *demoMode,
		Store:           st,
		Adapters:        mgr,
		Radar:           radar,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "AgentStalker error: %v\n", err)
		os.Exit(1)
	}
}
