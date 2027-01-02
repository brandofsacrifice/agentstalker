# NullIris

**Windows 10/11** · **Go 1.27+** · **0 Listening Ports** · **0 LLM Tokens** · [MIT License](LICENSE)

**A Windows 10/11 native desktop app to monitor your local and remote AI agents in one window — zero listening ports, zero LLM tokens, and no Electron / Node / Python bloat.**

Watch every **tool call**, **shell executable**, **thinking trace**, **exit code**, and **security risk flag** across **Antigravity**, **Codex**, **Claude Code**, **GrokBot**, **Remote SSH (Hermes, systemd, VPS agents)**, and custom agents.

> **One place to see what your agents did, get alerted to critical actions, and (for Claude Code) optionally stop them before they run.**

NullIris reads logs, so the app itself reports actions after they happen. Only the opt-in [Claude Code guard](docs/GUARD.md) acts beforehand.

---

## UI Preview

*Screenshots captured using mock data.*

| Live Feed · Flight Recorder · Pure-DOM Diff | Neural Constellation · Radar Sweep |
| :---: | :---: |
| ![NullIris Live Feed](docs/screenshots/01-live-feed.png) | ![NullIris Neural Constellation](docs/screenshots/02-neural-map.png) |
| **Per-Agent Resource Radar & Kill Gate** | **Triage Inbox & Secret Shield** |
| ![NullIris Resource Radar](docs/screenshots/03-radar.png) | ![NullIris Security Matrix](docs/screenshots/04-security-triage.png) |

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
  I --> RED["security.Redact (16 Detectors)"]
  RED --> RUL["security.EvaluateRules (0 Tokens)"]
  RUL --> S["50k Ring Buffer & Triage Store"]
  S <-->|"Native COM WebMessage (0 Ports)"| UI["Offline WebView2 HUD (SHA-256 CSP)"]
  S --> T["open_findings.json / triage.json"]
  T <--> SK["nulliris-triage Skill"]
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
# Run unit tests & static checks (PowerShell)
$env:CGO_ENABLED = '0'
go vet ./...
go test -v ./...

# Build stripped single-binary native GUI app
.\build.ps1

# Launch live against your local agents
.\dist\nulliris.exe

# Or test-drive with realistic synthetic demo data (no agents required)
.\dist\nulliris.exe --demo
```

### Headless Self-Check (Great for CI)
```powershell
go run ./cmd/nulliris --self-check
```

> **Note on unsigned binaries & Windows Smart App Control:** NullIris binaries are currently unsigned. On standard Windows 10/11 systems, SmartScreen may show an "Unknown publisher" prompt (*More info → Run anyway*) on downloaded binaries while local builds (`.\build.ps1`) run without SmartScreen prompts. On Windows 11 systems with **Smart App Control** set to **On**, Windows may block unsigned `.exe` files — including freshly built local binaries — because Smart App Control enforces code signing or cloud reputation with no per-app exclusions.

---

## Feature Guide (Tab by Tab)

New to NullIris? Every view is built so you can go from high-level glance to exact log line in one click — no memorizing flags required.

### Top Bar & Clickable Counters
- **60-Second Live Heartbeat:** Mini activity graph showing actions (cyan), thinking traces (violet), and risk flags (red) per second. Hover for exact counts.
- **Clickable KPIs:** Every counter opens a drill-down — **Agents · Sess** (all discovered sessions), **Events** (full stream), **Sec Flags** (Security Matrix), **Secrets** (Secret Shield provenance), and **Obs Tok** (observed token usage reported by your agents; NullIris itself spends **0** tokens).
- **Threat Posture Badge:** Instant status pill (`NOMINAL`, `ELEVATED`, or `THREAT ACTIVE`) driven live by your open triage queue.
- **`0 PORTS · OFFLINE UI` Seal:** Click to inspect the security posture & runtime SHA-256 CSP hashes (zero open ports, pure-Go loader, Remote SSH policy).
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
- **Opt-In Kill Gate:** Starts **`LOCKED · READ-ONLY`** on every launch. If you want to stop a stuck user-owned agent process, toggle to arm (session-only, never saved, no Admin/UAC), click `KILL`, verify the executable path in the confirmation modal, and confirm — every action is recorded in the in-session Live Feed audit trail.

### 4. Security Matrix (Triage Inbox)
Turns noisy security flags into a clear, actionable inbox you can actually work down to **Inbox Zero**.
- **Security vs. Operational:** Separates real security findings (`EXEC-*`, `PRIV-*`, `CRED-*`, `NET-*`, `SUPPLY-*`) from routine daemon retries or non-zero exit codes.
- **Plain-English Cards & Provenance:** Expand any grouped card to read *why* it flagged, what pattern matched, the exact `path:line` location, and a deterministic **`NI-XXXXXXXX`** finding ID.
- **Clear & Track:** Click **`✓ RESOLVE`**, **`FALSE POSITIVE`**, or **`ACCEPT RISK`** — counts drop live across Security Matrix, Live Feed, Fleet Rail, and Neural Map, and stay cleared across relaunches. Switch to **`RESOLVED`** anytime to review history or **`REOPEN`**.
- **Secret Shield Provenance:** Shows which detectors are clean (`0 HITS`) vs. actual cleartext patterns found in source logs (raw values are masked before entering memory, never stored).
- **Agent-Assisted Triage:** Click **`HAND OFF TO AGENT`** on a finding (or **`HAND OFF ALL (N)`** for a batch) to copy a prompt for the bundled [`.agents/skills/nulliris-triage`](.agents/skills/nulliris-triage/SKILL.md) skill, which inspects lines with secrets masked and waits for your confirmation before scrubbing a rotated credential. The skill (not the app) needs Python 3, for example through `uv`.
- **Redacted Reports:** Export double-redacted `.md` or `.json` snapshots to `Documents\NullIris-Reports`.

### 5. Sources
Live health telemetry (`watching` / `idle` / `error`, files tracked, bytes read, events emitted) for every built-in and custom watcher, plus a compact 3-tab panel:
- **Local Watcher:** Add any local `*.jsonl` or `*.log` file, folder, or glob.
- **Remote SSH:** Add pull-only VPS log watchers (`file`, `journald`, or `forced` key-pinned mode) with a **`TEST SSH`** pre-flight button before saving. No SSH keys or passwords are stored.
- **Watch Rules:** Create custom local regex triggers (`WATCH-XXX`) that flag matching events with your chosen severity — zero tokens spent.

### Critical Alerts
A Windows notification appears when a new critical finding arrives while NullIris is running. Each finding alerts once, and bursts are combined. Turn this off with `--no-alerts` or in Windows notification settings.

### Claude Code Guard (Opt-In)
`nulliris.exe --guard ask` runs as a Claude Code hook and asks you before a critical command executes. See [docs/GUARD.md](docs/GUARD.md).

### Headless Triage CLI Bridge

PowerShell does not wait for GUI-subsystem programs, so the prompt may return before the output; append `| Out-Host` to wait for it.

```powershell
.\dist\nulliris.exe --triage-list
.\dist\nulliris.exe --triage-resolve NI-1234ABCD --triage-status accepted_risk --triage-note "Reviewed local command"
.\dist\nulliris.exe --triage-reopen NI-1234ABCD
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
- [Claude Code Guard](docs/GUARD.md)
- [Remote SSH Watchers (Pull-Only VPS Monitoring)](docs/REMOTE_SSH.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
- [Vulnerability Disclosure Policy](SECURITY.md)

## License

MIT — see [LICENSE](LICENSE).
