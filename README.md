# AgentStalker

![License: MIT](https://img.shields.io/badge/license-MIT-34d399.svg)
![Go 1.27+](https://img.shields.io/badge/go-1.27%2B-22d3ee.svg)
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

Requires **Go 1.27+** on Windows 10/11 (Edge WebView2 Runtime is preinstalled on Windows 11).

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

> **Note on unsigned prebuilt binaries:** Release binaries on GitHub are currently unsigned (published with `SHA256SUMS.txt`). On downloaded `.exe` files, Windows SmartScreen may show an "Unknown publisher" warning, and Windows 11 machines with **Smart App Control** enabled may block unsigned downloads until code signing is added. Building from source (`.\build.ps1`) runs locally with no prompts.

---

## Feature Guide (Tab by Tab)

New to AgentStalker? Every view is built so you can go from high-level glance to exact log line in one click — no memorizing flags required.

### Top Bar & Clickable Counters
- **60-Second Live Heartbeat:** Mini activity graph showing actions (cyan), thinking traces (violet), and risk flags (red) per second. Hover for exact counts.
- **Clickable KPIs:** Every counter opens a drill-down — **Agents · Sess** (all discovered sessions), **Events** (full stream), **Sec Flags** (Security Matrix), **Secrets** (Secret Shield provenance), and **Obs Tok** (observed token usage reported by your agents; AgentStalker itself spends **0** tokens).
- **Threat Posture Badge:** Instant status pill (`NOMINAL`, `ELEVATED`, or `THREAT ACTIVE`) driven live by your open triage queue.
- **`0 PORTS · OFFLINE UI` Seal:** Click to inspect the live self-audit (CSP SHA-256 hashes, zero open ports, pure-Go loader, Remote SSH policy).
- **`Ctrl+K` Command Palette:** Jump to any view, session, risk filter, or redacted report export from the keyboard.

### 1. Live Feed
Your real-time stream across every connected local and remote agent.
- **Fleet Rail (Left):** Click `ALL FLEET` or any single agent/subagent session. Risk badges clear automatically as you resolve alerts.
- **Quick Filters:** Filter by event kind (`ALL`, `ACTIONS`, `EXEC`, `THINKING`, `LOGS`), exact severity (`CRIT`, `HIGH`, `WARN`), live search / `/regex/`, or toggle **`TRIAGED`** to peek at already-cleared alerts.
- **Stream vs. Mind & Hands:** Switch to **`MIND & HANDS`** to see each agent's reasoning (`THINKING`) side-by-side with the exact commands or file edits it triggered on that turn.
- **Session DNA & Flight Recorder Replay:** Selecting a session reveals its `0–100` Trust Score ring, Read/Write/Exec/Think/Net DNA bar, prompt cache efficiency, failure-loop detector, and a chronological scrubber — click any tick or hit **`▶ REPLAY`** (`1x` / `2x` / `4x`) to watch the session play back step by step.
- **Event Inspector (Right):** Full redacted metadata, plain-English risk audit, copyable shell command cards, and color-coded inline diffs for `edit_file` actions (built strictly with safe DOM APIs).

### 2. Neural Map
An interactive visual map of how your agents connect to your machine, remote servers, commands, and alerts.
- **Color-Coded Hubs:** Green **`LOCAL HOST`**, teal dashed **`REMOTE VPS`** hubs (with dashed SSH edges), cyan agent runtimes, violet thinking-heavy sessions, crimson security flags, and amber cleartext secret nodes.
- **Interactive Navigation:** Drag to pan, scroll to zoom, click any node to highlight its connected edges and inspect telemetry, or toggle **`RISK PATHS ONLY`** to isolate active issues. Newly added VPS and custom watchers always appear here automatically.

### 3. Radar
A lightweight Task Manager scoped strictly to AI agent processes (zero PowerShell/shell spawning).
- **Per-Agent Resource Deck:** Cards grouped by agent family (`Antigravity`, `Codex`, `Claude Code`, `GrokBot`, etc.) showing live CPU %, RAM, peak RAM, thread count, and 60-second dual-trace sparklines. Click a card to filter the process tree.
- **Command Frequency Ledger:** Deduplicated shell commands sorted by frequency — click any row to filter Live Feed to that command.
- **Opt-In Kill Gate:** Starts **`LOCKED · READ-ONLY`** on every launch. If you want to stop a stuck user-owned agent process, toggle to arm (session-only, never saved, no Admin/UAC), click `KILL`, verify the executable path in the confirmation modal, and confirm — every action is recorded in the Live Feed audit trail.

### 4. Security Matrix (SOC Triage Inbox)
Turns noisy security flags into a clear, actionable inbox you can actually work down to **Inbox Zero**.
- **Security vs. Operational:** Separates real security findings (`EXEC-*`, `PRIV-*`, `CRED-*`, `NET-*`, `SUPPLY-*`) from routine daemon retries or non-zero exit codes.
- **Plain-English Cards & Provenance:** Expand any grouped card to read *why* it flagged, what pattern matched, the exact `path:line` location, and a deterministic **`AS-XXXXXXXX`** finding ID.
- **Clear & Track:** Click **`✓ RESOLVE`**, **`FALSE POSITIVE`**, or **`ACCEPT RISK`** — counts drop live across Security Matrix, Live Feed, Fleet Rail, and Neural Map, and stay cleared across relaunches. Switch to **`RESOLVED`** anytime to review history or **`REOPEN`**.
- **Secret Shield Provenance:** Shows which detectors are clean (`0 HITS`) vs. actual cleartext patterns found in source logs (raw values are masked before entering memory, never stored).
- **Agent-Assisted Triage:** Click **`HAND OFF TO AGENT`** on a finding (or **`HAND OFF ALL (N)`** for a batch) to copy a prompt for the bundled [`.agents/skills/agentstalker-triage`](.agents/skills/agentstalker-triage/SKILL.md) skill, which inspects lines with secrets masked and waits for your confirmation before scrubbing a rotated credential.
- **Redacted Reports:** Export double-redacted `.md` or `.json` snapshots to `Documents\AgentStalker-Reports`.

### 5. Sources
Live health telemetry (`watching` / `idle` / `error`, files tracked, bytes read, events emitted) for every built-in and custom watcher, plus a compact 3-tab panel:
- **Local Watcher:** Add any local `*.jsonl` or `*.log` file, folder, or glob.
- **Remote SSH:** Add pull-only VPS log watchers (`file`, `journald`, or `forced` key-pinned mode) with a **`TEST SSH`** pre-flight button before saving. No SSH keys or passwords are stored.
- **Watch Rules:** Create custom local regex triggers (`WATCH-XXX`) that flag matching events with your chosen severity — zero tokens spent.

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
- [Contributing Guide](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
- [Vulnerability Disclosure Policy](SECURITY.md)

## License

MIT — see [LICENSE](LICENSE).
