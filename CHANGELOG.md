# Changelog

All notable changes to **NullIris** are documented in this file.

## v0.14.0
- **Alerts:** new critical findings raise a Windows notification (`--no-alerts` turns it off).
- **Claude Code guard:** opt-in `--guard ask|deny` hook checks commands against the critical rules before they run. See `docs/GUARD.md`.
- **Severity:** wiping a drive or home folder is now critical; `chmod 777` is now high and has its own rule, `PRIV-002`.
- **Wording:** replaced security jargon in the UI and docs with plain descriptions.
- **Detection:** drive/home wipes via `Remove-Item`, `rd /s` and `rm -rf /*` are now caught in any argument order (some previously produced no finding). Added `iex (irm ...)`, `DownloadString`, `bash <(curl ...)`, `powershell -e`, `cat .env`, `npx --yes` and multi-line `curl` uploads.
- **False positives:** `curl -f`, `curl ... | cut -d`, `.env.example` and edits that merely mention `.env` no longer flag.
- **Claude Code:** token usage is counted once per message (was once per content block), replayed bookkeeping records are skipped, and session titles, file names, exit codes and subagent parents are shown.
- **Codex:** shell commands are unwrapped from JSON arguments; cached tokens are no longer counted twice.
- **Triage:** finding IDs cover the whole command and file path, so dismissing one finding cannot hide another with the same first 60 characters. Findings on longer commands or on file paths that were already resolved will reopen once.
- **Visibility:** records over 512 KB appear as a feed entry instead of being dropped silently.
- **CLI:** `--version`, `--self-check` and `--triage-*` now print in the terminal from the release build.
- **Build:** `build.ps1` and the release workflow stop when vet or tests fail.

## v0.13.0
- Added dedicated **Remote VPS orbital hubs** (`remote_host`) and dashed teal `ssh` edges in **2 NEURAL MAP**, always pinning every `remote-*` and `custom-*` source regardless of session cap.
- Added **`TEST SSH`** read-only connectivity check (`testRemoteSource` IPC) using the exact same hardened SSH flags, with redacted error reporting.
- Consolidated **5 SOURCES** right-hand builder into a single tabbed panel (**Local Watcher** | **Remote SSH** | **Watch Rules**).
- Added **`HAND OFF ALL (N)`** batch triage button in **4 SECURITY MATRIX**.
- Added `CHANGELOG.md`, `CONTRIBUTING.md`, GitHub issue/PR templates, README badges, and an architecture overview diagram.

## v0.12.0
- Added pull-only **Remote SSH Watchers** (`file`, `journald`, and `forced` key-pinned modes) over the OS `ssh` binary with zero listening ports, zero stored keys/passwords, strict host/path validation, hidden Windows console spawning, bounded `512 KB` streaming, and exponential backoff.
- Added Hermes/Python structured log, systemd `journald` JSON, generic JSONL, and plain-text parsing with noisy housekeeping classification.
- Added `docs/REMOTE_SSH.md` and updated `docs/SECURITY_ARCHITECTURE.md` (Section 9).
- Refined README copy, security posture table, UI labels (`0 PORTS · OFFLINE UI`, `LOCAL HOST`), and mock screenshots.

## v0.11.0
- Fixed Live Feed severity pills (`CRIT` / `HIGH` / `WARN`), Fleet Rail badges, and Neural Map nodes to stay synced with resolved triage state live and across relaunches.
- Added `IncludeResolved` filter + `TRIAGED` toggle pill in Live Feed, highest-severity-first rule sorting, and `triage_helper.py` self-trigger exemption.
- Added **Flight Recorder Replay** (`1x` / `2x` / `4x`), top-bar **Threat Posture** badge (`NOMINAL` / `ELEVATED` / `THREAT ACTIVE`), Neural Map radar sweep & sonar pulses, and mock screenshot gallery.

## v0.10.0
- Added line-accurate 1-based source provenance (`ReadNumberedLinesFrom` with `ReadSlice('\n')`).
- Added persistent SOC Triage Ledger (`triage.json`, `open_findings.json`, deterministic `NI-XXXXXXXX` IDs, live reload detection) and headless CLI triage flags.
- Added **SOC Triage Inbox** UI (`OPEN` / `RESOLVED`, **Inbox Zero** banner, `✓ RESOLVE` / `FALSE POSITIVE` / `ACCEPT RISK` / `REOPEN` / `HAND OFF TO AGENT`).
- Added bundled companion skill `.agents/skills/nulliris-triage` (`triage_helper.py`) and `.github/workflows/release.yml`.

## v0.9.0
- Added humanized intent cards (`READ`/`EDIT`/`WRITE`/`FIND`), shell binary cards with `COPY CMD`, pure-DOM inline `edit_file` diff viewer, relative timestamps, and `J`/`K`/`Space`/`/` keyboard navigation.

## v0.8.0
- Added 5-layer zero-trust scoped process termination gate (`Arm → Confirm → Audit Trail`), strictly unprivileged and session-only.

## v0.7.0
- Added per-agent live Win32 CPU/RAM resource deck with 60s dual-trace sparklines.

## v0.6.0
- Added **Mind & Hands** causal split view and user-defined local regex watchdog triggers (`WATCH-XXX`).

## v0.5.0
- Added zero-token **Behavioral DNA** fingerprints, Trust Score SVG rings, failure-loop detection, and interactive Time-Travel Scrubber.

## v0.4.0
- Added interactive 60fps HiDPI **Neural Constellation** blast-radius graph with packet pulses and `RISK PATHS ONLY` isolation.

## v0.3.0 – v0.3.1
- Fixed Live Feed flex-shrink collapse, added procedural multi-resolution PE icon (`scripts/genicon.go`), improved false-positive suppression, and exempted test/demo file writes from real cleartext leak counts.

## v0.2.0
- Added clickable KPI drill-down modals, severity filters, plain-English risk briefs, and Secret Shield provenance panel.

## v0.1.0
- Initial pure-Go (`CGO_ENABLED=0`), zero-port, offline WebView2 desktop HUD with Antigravity, Codex, Claude Code, GrokBot, and custom local log adapters.
