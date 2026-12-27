package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/brandofsacrifice/agentstalker/internal/adapters"
	"github.com/brandofsacrifice/agentstalker/internal/config"
	"github.com/brandofsacrifice/agentstalker/internal/model"
	"github.com/brandofsacrifice/agentstalker/internal/procmon"
	"github.com/brandofsacrifice/agentstalker/internal/store"
	"github.com/brandofsacrifice/agentstalker/internal/triage"
	"github.com/brandofsacrifice/agentstalker/internal/ui"
)

const version = "0.13.0"

func main() {
	devMode := flag.Bool("dev", false, "Enable WebView2 DevTools for local UI debugging")
	demoMode := flag.Bool("demo", false, "Populate mock demo events (no local agents required)")
	selfCheck := flag.Bool("self-check", false, "Run read-only local discovery + process radar headlessly and print summary")
	triageList := flag.Bool("triage-list", false, "Scan local logs read-only, refresh open_findings.json, and print redacted JSON")
	triageResolve := flag.String("triage-resolve", "", "Persist a resolution for the given finding ID (e.g. AS-1234ABCD)")
	triageStatus := flag.String("triage-status", triage.StatusResolved, "Resolution status: resolved | false_positive | accepted_risk")
	triageNote := flag.String("triage-note", "", "Optional plain-text resolution note (never include raw secrets)")
	triageBy := flag.String("triage-by", "cli", "Actor recording the triage disposition")
	triageReopen := flag.String("triage-reopen", "", "Reopen a previously resolved finding ID")
	showVersion := flag.Bool("version", false, "Print version and security architecture info")
	flag.Parse()

	if *showVersion {
		fmt.Printf("AgentStalker v%s (pure-Go, local-only, zero-token, 0 listening ports)\n", version)
		return
	}

	triagePath, _ := triage.DefaultPath()
	openFindingsPath, _ := triage.OpenFindingsPath()
	var triageMgr *triage.Manager
	var triageErr error
	if *demoMode {
		// Isolate --demo completely from the user's real triage.json / open_findings.json.
		triageMgr, _ = triage.Load("")
		openFindingsPath = ""
	} else {
		triageMgr, triageErr = triage.Load(triagePath)
		if triageErr != nil {
			fmt.Fprintf(os.Stderr, "warning: %v\n", triageErr)
		}
		if *selfCheck {
			// Keep --self-check strictly read-only.
			openFindingsPath = ""
		}
	}

	if *triageResolve != "" {
		err := triageMgr.Resolve(model.TriageResolution{
			FindingID:  *triageResolve,
			Status:     *triageStatus,
			Note:       *triageNote,
			ResolvedBy: *triageBy,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "triage-resolve failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("resolved %s (%s)\n", *triageResolve, *triageStatus)
		return
	}

	if *triageReopen != "" {
		if err := triageMgr.Reopen(*triageReopen); err != nil {
			fmt.Fprintf(os.Stderr, "triage-reopen failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("reopened %s\n", *triageReopen)
		return
	}

	cfgPath, _ := config.DefaultPath()
	cfgMgr, err := config.Load(cfgPath)
	if err != nil {
		// Fall back cleanly to in-memory empty config rather than crashing.
		cfgMgr, _ = config.Load("")
	}

	st := store.New(store.DefaultCapacity, version)
	st.SetTriage(triageMgr, openFindingsPath)
	defer st.Close()

	mgr := adapters.NewManager(st, cfgMgr)
	defer mgr.Stop()

	if *demoMode {
		adapters.SeedDemo(mgr)
	}

	if *triageList {
		if !*demoMode {
			mgr.ScanOnce()
		}
		_ = st.SyncOpenFindings()
		findings := st.OpenFindings()
		out := map[string]any{
			"open_count":     len(findings),
			"resolved_count": len(triageMgr.List()),
			"snapshot_path":  openFindingsPath,
			"findings":       findings,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return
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
		fmt.Printf("listening_ports=%d (COM IPC only)\n", posture.ListeningPorts)
		fmt.Printf("csp_style_hash=%s\n", styleHash)
		fmt.Printf("csp_script_hash=%s\n", scriptHash)
		fmt.Printf("sessions_discovered=%d\n", len(sessions))
		fmt.Printf("events_total=%d (actions=%d exec=%d thinking=%d logs=%d alerts=%d)\n",
			counts.Total, counts.Actions, counts.Exec, counts.Thinking, counts.Logs, counts.Alerts)
		fmt.Printf("security_flags=critical:%d high:%d warn:%d\n",
			posture.SecurityAlertsBySeverity["critical"], posture.SecurityAlertsBySeverity["high"], posture.SecurityAlertsBySeverity["warn"])
		fmt.Printf("operational_warns=%d\n", posture.OperationalAlertsTotal)
		fmt.Printf("cleartext_hits_in_source_logs=%d\n", posture.SecretsRedactedTotal)
		fmt.Printf("open_findings_snapshot=%s\n", openFindingsPath)
		fmt.Printf("resolved_findings=%d\n", posture.ResolvedCount)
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
		Triage:          triageMgr,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "AgentStalker error: %v\n", err)
		os.Exit(1)
	}
}
