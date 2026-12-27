# AgentStalker

**Zero-token, air-gapped, pure-Go surveillance HUD for your local AI agents.**

Watch every **tool call**, **shell executable**, **thinking trace**, **exit code**, and **security risk flag** across **Antigravity**, **Codex**, **Claude Code**, **GrokBot**, and custom agents — in a single native desktop window with **0 open TCP/UDP ports**, **0 LLM tokens spent**, and **no Electron / Node / Python bloat**.

> *"I care about security, but reading raw agent logs all day is counterproductive."* — Meet **AgentStalker**.

---

## Inside AgentStalker (2050 HUD Preview)

*All screenshots below are rendered using 100% synthetic mock telemetry (`nebula-api`, `quantum-mesh`, `sentinel-core`, `edge-proxy`).*

| Live Feed · Flight Recorder · Pure-DOM Diff | Neural Constellation · Radar Sweep |
| :---: | :---: |
| ![AgentStalker Live Feed](docs/screenshots/01-live-feed.png) | ![AgentStalker Neural Constellation](docs/screenshots/02-neural-map.png) |
| **Per-Agent Resource Radar & Kill Gate** | **SOC Triage Inbox & Secret Shield** |
| ![AgentStalker Resource Radar](docs/screenshots/03-radar.png) | ![AgentStalker Security Matrix](docs/screenshots/04-security-triage.png) |

---

## Why AgentStalker Is More Secure Than Commercial Desktop Dashboards

| Security Control | Typical Electron / Localhost Dashboard | **AgentStalker** |
| :--- | :--- | :--- |
| **Network Surface** | Opens `127.0.0.1:PORT` HTTP/WebSocket server (vulnerable to CSRF, DNS rebinding, local probing) | **0 listening TCP/UDP ports** — UI loads from embedded memory via WebView2 `NavigateToString` |
| **IPC Channel** | HTTP JSON API / unauthenticated local sockets | **In-process native WebView2 COM WebMessage** |
| **Outbound Requests** | CDNs, Google Fonts, telemetry, auto-updaters | **Hard-blocked at WebView2 layer (`403 Forbidden`)** + `connect-src 'none'` |
| **Content Security Policy** | Missing or `'unsafe-inline'` | **Runtime SHA-256 CSP hashes** computed over exact embedded CSS & JS |
| **XSS Protection** | Markdown / HTML renderers over untrusted agent output | **Zero `innerHTML` anywhere** — pure DOM `createElement()` + `.textContent` |
| **Secret Handling** | Displays raw tokens in logs & crash dumps | **Mandatory in-memory redaction** before ring buffer, IPC, or disk export (`[REDACTED:<TYPE>]`) |
| **Binary Loading** | Reflective in-memory DLL loaders (`go-winloader`) that trip AV | **Pure-Go (`CGO_ENABLED=0`) native loader** directly using Microsoft's signed WebView2 Runtime |
| **LLM Cost** | "AI log summarizer" burning tokens | **0 tokens** — 100% deterministic Go rules & regex engine |
| **Process Enumeration** | Spawns `powershell.exe` / `wmic` / `cmd.exe` | **Native Win32 `CreateToolhelp32Snapshot`** (zero shell spawning) |
| **File Access** | Read/write or broad watchers | **Strictly read-only** (`os.O_RDONLY`, SQLite `mode=ro&query_only=ON`) |

---

## Supported Agents Out of the Box

| Agent | Default Local Path | Captured Telemetry |
| :--- | :--- | :--- |
| **Antigravity** | `~/.gemini/antigravity/` | Full `thinking` traces, `tool_calls`, `run_command` shell execs, `exit_code`, subagent trees, token counts, SQLite titles |
| **Codex** | `~/.codex/` | Reasoning traces, function/custom tool calls, outputs, token usage checkpoints |
| **Claude Code** | `~/.claude/projects/` | Thinking blocks, `Bash` / `PowerShell` / tool calls, tool results, token usage |
| **GrokBot** | `~/.grokbot/local-exec-daemon.log` | Daemon connection state, permission denials, execution errors |
| **Custom Agents** | Configured in **Sources & Plugins** | Any local `*.jsonl` or `*.log` file, directory, or glob |

---

## Quick Start (Build from Source)

Requires **Go 1.22+** on Windows 10/11 (Edge WebView2 Runtime is preinstalled on Windows 11).

```powershell
# Run unit tests & static checks
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test -v ./...

# Build stripped single-binary native GUI app
.\build.ps1

# Launch live against your local agents
.\dist\agentstalker.exe

# Or test-drive with realistic synthetic demo data (no agents required)
.\dist\agentstalker.exe --demo
```

### Headless Self-Check (Great for CI)
```powershell
go run ./cmd/agentstalker --self-check
```

---

## What Makes It Feel Like 2030

- **Live Neural Constellation (`2`):** Interactive 60fps HiDPI blast-radius graph connecting the Air-Gapped Host Core, agent runtimes, sessions/subagents, executed binaries, and cleartext-leak nodes with a rotating radar sweep cone, critical/secret sonar pulse rings, animated data-packet pulses, drag/zoom, blast-radius hover highlighting, and `RISK PATHS ONLY` isolation.
- **Behavioral DNA, Trust Scores & Flight Recorder Replay (`▶ REPLAY`):** Zero-token Trust Score SVG rings, Read/Write/Exec/Think/Net DNA bars, prompt cache efficiency %, failure-loop detection, and an interactive Time-Travel Scrubber with `1x` / `2x` / `4x` automated step-by-step **Flight Recorder** replay.
- **Live Threat Posture HUD:** Persistent top-bar DEFCON badge (`NOMINAL` / `ELEVATED` / `THREAT ACTIVE`) synced live with your open SOC triage queue — click to jump straight into `4 SECURITY MATRIX`.
- **Mind & Hands Causal Split View:** Toggle `MIND & HANDS` inside Live Feed to pair every `THINKING` trace (intent) side-by-side with the exact `ACTION` / `EXEC` tool calls (execution) on the same turn.
- **Context-Aware Zero-FP Rules + Custom Watchdogs:** Separates real security findings from operational daemon retries, suppresses regex/doc/test-fixture false positives, flags loopback RPCs accurately, and lets you add custom local regex watchdog triggers (`WATCH-XXX`).
- **Crystal-Clear Secret Shield Provenance:** Distinguishes `0 CLEAN` armed detectors from actual cleartext patterns found in source logs (masked in UI, linked to source log path, zero raw values ever stored).
- **Per-Agent Live Resource Monitor + 5-Layer Kill Gate (`3 RADAR`):** Real Win32 CPU %, RAM, Peak RAM, threads, full exe paths, and 60s dual-trace sparklines grouped per agent family (`Antigravity`, `GrokBot`, `Codex`, etc.), plus an optional session-only **Arm → Confirm → Audit Trail** kill gate (zero Admin, zero UAC, strictly scoped to tracked user-owned agent processes).
- **SOC Triage Inbox & `agentstalker-triage` Companion Skill (`4 SECURITY MATRIX`):** Deterministic `AS-XXXXXXXX` finding IDs, line-accurate `path:line` source provenance, persistent `triage.json` resolutions (`OPEN` / `RESOLVED` / `FALSE POSITIVE` / `ACCEPTED RISK`), live-sync **Inbox Zero** mode, and one-click **Hand Off to Agent** prompts that work seamlessly with the bundled [`.agents/skills/agentstalker-triage`](.agents/skills/agentstalker-triage/SKILL.md) skill to vault/rotate and scrub cleartext secret lines safely.
- **Humanized Intent Cards & Pure-DOM Diff Inspector:** `READ`/`EDIT`/`WRITE`/`FIND` semantic badges, bold `$_` shell binary cards with one-click `COPY CMD`, relative timestamps, `J`/`K`/`Space`/`/` power navigation, and color-coded inline diffs for every `edit_file` action (zero `innerHTML`).
- **100% Clickable KPIs & Branded Native `.exe` Icon:** Every top-bar counter opens a live drill-down modal (Fleet Directory, Observed Token Burn, Security Matrix, Secret Provenance, Security Self-Audit). Pure-Go procedural multi-resolution Cyber-Radar Eye icon embedded right inside `agentstalker.exe`.

### Headless Triage CLI Bridge
```powershell
.\dist\agentstalker.exe --triage-list
.\dist\agentstalker.exe --triage-resolve AS-1234ABCD --status accepted_risk --note "Reviewed local command"
.\dist\agentstalker.exe --triage-reopen AS-1234ABCD
```

## Keyboard Shortcuts

- `1` / `2` / `3` / `4` / `5` — Switch between **Live Feed**, **Neural Map**, **Radar**, **Security Matrix**, and **Sources**
- `J` / `K` (or `↓` / `↑`) — Step through Live Feed events & update Inspector
- `Space` — Toggle quick-peek expand on selected event
- `/` — Focus search/regex filter
- `Ctrl+K` — Open the **Command Palette**
- `Esc` — Close active modal

---

## Documentation

- [Security Architecture & Threat Model](docs/SECURITY_ARCHITECTURE.md)
- [Windows 11 Smart App Control & Code Signing](docs/CODE_SIGNING.md)
- [Vulnerability Disclosure Policy](SECURITY.md)

## License

MIT — see [LICENSE](LICENSE).
