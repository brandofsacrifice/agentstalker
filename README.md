# AgentStalker

![License: MIT](https://img.shields.io/badge/license-MIT-34d399.svg)
![Go 1.22+](https://img.shields.io/badge/go-1.22%2B-22d3ee.svg)
![Platform: Windows](https://img.shields.io/badge/platform-Windows%2010%2F11-60a5fa.svg)
![Ports: 0 Listening](https://img.shields.io/badge/ports-0%20listening-10b981.svg)

**Zero-token, pure-Go surveillance HUD for your local and remote AI agents.**

Watch every **tool call**, **shell executable**, **thinking trace**, **exit code**, and **security risk flag** across **Antigravity**, **Codex**, **Claude Code**, **GrokBot**, **Remote SSH (Hermes, systemd, VPS agents)**, and custom agents — in a single native desktop window with **0 open TCP/UDP ports**, **0 LLM tokens spent**, and **no Electron / Node / Python bloat**.

> **Centralized way to monitor all your agents and mitigate risk effectively and safely.**

---

## UI Preview

*Screenshots captured using mock data.*

| Live Feed · Flight Recorder · Pure-DOM Diff | Neural Constellation · Radar Sweep |
| :---: | :---: |
| ![AgentStalker Live Feed](docs/screenshots/01-live-feed.png) | ![AgentStalker Neural Constellation](docs/screenshots/02-neural-map.png) |
| **Per-Agent Resource Radar & Kill Gate** | **SOC Triage Inbox & Secret Shield** |
| ![AgentStalker Resource Radar](docs/screenshots/03-radar.png) | ![AgentStalker Security Matrix](docs/screenshots/04-security-triage.png) |

---

## Security Architecture

| Control | Implementation |
| :--- | :--- |
| **Network Surface** | **0 listening TCP/UDP ports** — UI loads from embedded memory via WebView2 `NavigateToString` |
| **IPC Channel** | **In-process native WebView2 COM WebMessage** (no localhost HTTP/WebSocket server) |
| **Offline UI** | **Outbound requests blocked (`403 Forbidden`)** + `connect-src 'none'` inside WebView2 |
| **Content Security Policy** | **Runtime SHA-256 CSP hashes** computed over exact embedded CSS & JS bytes |
| **XSS Protection** | **Zero `innerHTML` anywhere** — pure DOM `createElement()` + `.textContent` |
| **Secret Handling** | **Mandatory in-memory redaction** before ring buffer, IPC, or disk export (`[REDACTED:<TYPE>]`) |
| **Binary Loading** | **Pure-Go (`CGO_ENABLED=0`) native loader** calling Microsoft's signed WebView2 Runtime directly |
| **LLM Cost** | **0 tokens** — 100% deterministic Go rules & regex engine |
| **Process Enumeration** | **Native Win32 `CreateToolhelp32Snapshot`** (zero shell spawning) |
| **File Access** | **Strictly read-only** (`os.O_RDONLY`, SQLite `mode=ro&query_only=ON`) |
| **Remote VPS Feeds** | **Pull-only OS `ssh.exe`** (`BatchMode=yes`, `StrictHostKeyChecking=yes`, `ForwardAgent=no`, 0 keys stored) |

### How It Works

```mermaid
flowchart LR
  L["Local Logs & SQLite (O_RDONLY)"] --> I["Manager.Ingest"]
  R["Remote VPS (Pull-Only OS ssh)"] --> I
  I --> RED["security.Redact (13 Detectors)"]
  RED --> RUL["security.EvaluateRules (0 Tokens)"]
  RUL --> S["50k Ring Buffer & Triage Store"]
  S <-->|"Native COM WebMessage (0 Ports)"| UI["Offline WebView2 HUD (SHA-256 CSP)"]
  S --> T["open_findings.json / triage.json"]
  T <--> SK["agentstalker-triage Skill"]
```

---

## Supported Agents Out of the Box

| Agent | Default Local Path | Captured Telemetry |
| :--- | :--- | :--- |
| **Antigravity** | `~/.gemini/antigravity/` | Full `thinking` traces, `tool_calls`, `run_command` shell execs, `exit_code`, subagent trees, token counts, SQLite titles |
| **Codex** | `~/.codex/` | Reasoning traces, function/custom tool calls, outputs, token usage checkpoints |
| **Claude Code** | `~/.claude/projects/` | Thinking blocks, `Bash` / `PowerShell` / tool calls, tool results, token usage |
| **GrokBot** | `~/.grokbot/local-exec-daemon.log` | Daemon connection state, permission denials, execution errors |
| **Remote SSH (VPS)** | Pull-only OS `ssh` (`file` / `journald` / `forced`) | Hermes logs, systemd `journald` JSON, remote JSONL & plain logs (0 keys stored) |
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

## Key Features

- **Live Neural Constellation (`2`):** Interactive 60fps HiDPI blast-radius graph connecting the Local Host core, agent runtimes, sessions/subagents, executed binaries, and cleartext-leak nodes with a rotating radar sweep cone, critical/secret sonar pulse rings, animated data-packet pulses, drag/zoom, blast-radius hover highlighting, and `RISK PATHS ONLY` isolation.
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
- [Remote SSH Watchers (Pull-Only VPS Monitoring)](docs/REMOTE_SSH.md)
- [Windows 11 Smart App Control & Code Signing](docs/CODE_SIGNING.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
- [Vulnerability Disclosure Policy](SECURITY.md)

## License

MIT — see [LICENSE](LICENSE).
