# AgentStalker Security Architecture & Threat Model

## Design Goal

AgentStalker exists to inspect autonomous AI agents that routinely execute shell commands, read arbitrary files, and process untrusted web/repo inputs. That means **every byte ingested from an agent log must be treated as hostile input**.

## Threat Model & Mitigations

### 1. Stored / Reflected XSS via Malicious Agent Logs
- **Threat:** A prompt-injected agent outputs `<img src=x onerror=...>` or crafted JSON payloads inside a tool call or thinking trace.
- **Mitigation:**
  - `internal/ui/assets/app.js` contains **zero** assignments to `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, or `eval`.
  - Every UI node (including the syntax-highlighted JSON tree) is built strictly with `document.createElement()` and `.textContent`.
  - Runtime **SHA-256 CSP** locks `script-src` and `style-src` to exact embedded bytes and forbids inline event handlers.

### 2. Localhost Port Hijacking / CSRF / DNS Rebinding
- **Threat:** Dashboards that spin up `http://127.0.0.1:PORT` expose a local attack surface to browser tabs, extensions, or other local processes.
- **Mitigation:**
  - AgentStalker binds **zero TCP or UDP sockets**.
  - HTML/CSS/JS are embedded via `go:embed` and loaded directly into WebView2 memory via `NavigateToString`.
  - Bidirectional IPC uses WebView2's native COM `window.chrome.webview.postMessage` / `PostWebMessageAsString`.

### 3. Secret Leakage into UI, Memory Dumps, or Exported Reports
- **Threat:** Agents accidentally echo API keys, JWTs, bearer tokens, webhook URLs, or PEM private keys.
- **Mitigation:**
  - `internal/security/redact.go` runs inside `adapters.Manager.Ingest()` **before** an event ever enters the ring buffer, statistics, or IPC queue.
  - Only the count and pattern category (e.g., `OPENAI_KEY`) are retained — never the raw value.
  - `internal/export/report.go` runs a **second-pass redaction** over the entire serialized report before writing to `%USERPROFILE%\Documents\AgentStalker-Reports` (`0600` perms).

### 4. Arbitrary File Write from Compromised Frontend
- **Threat:** If a WebView2 renderer bug ever allowed forged IPC messages, a caller might try to overwrite arbitrary files.
- **Mitigation:**
  - The IPC `exportReport` handler accepts only `format` (`md` | `json`), `session_id`, and `alerts_only`. It **never** accepts a target file path from JavaScript.
  - Reports are written solely inside `%USERPROFILE%\Documents\AgentStalker-Reports`.

### 5. Network Exfiltration from Embedded Browser Engine
- **Threat:** Accidental or malicious remote image/font/fetch loading.
- **Mitigation:**
  - WebView2 `WebResourceRequested` intercepts `*` across all resource contexts and returns `403 Forbidden` for any URI not starting with `about:` or `data:`.
  - CSP enforces `default-src 'none'; connect-src 'none'; img-src data:; frame-src 'none'; object-src 'none';`.
  - Browser permissions are globally denied (`CoreWebView2PermissionStateDeny`).
  - Chromium background networking flags (`--disable-background-networking`, `--no-pings`, `--disable-sync`, `--disable-extensions`) are enforced.

### 6. Reflective DLL Loading / AV False Positives
- **Threat:** `go-winloader` maps `WebView2Loader.dll` from memory, mimicking malware packers and triggering Windows Defender heuristics.
- **Mitigation:**
  - Built with `wailsapp/go-webview2` default pure-Go native loader (`!native_webview2loader`), which discovers and calls Microsoft's installed, signed `EmbeddedBrowserWebView.dll` directly via standard OS APIs.
  - Note: `github.com/jchv/go-winloader` appears only as an `// indirect` transitive requirement of `wailsapp/go-webview2` in `go.mod` and is never imported or compiled into the binary (verifiable via `go list -deps ./cmd/agentstalker`).

### 7. Log-Bomb OOM & SQLite Lock Contention
- **Threat:** A runaway agent writes a 500 MB single JSON line or holds an exclusive SQLite write lock.
- **Mitigation:**
  - `security.ReadNumberedLinesFrom` (and `security.ReadLinesFrom`) enforces `MaxLineBytes = 512 KB` and `MaxBodyBytes = 32 KB`.
  - Ring buffer is strictly bounded at `50,000` events.
  - Antigravity's SQLite DB is opened strictly read-only (`?mode=ro&_pragma=busy_timeout(1500)&_pragma=query_only(ON)`).

### 8. Scoped Zero-Trust Process Termination Gate
- **Threat:** Allowing a monitoring UI to terminate processes can erode user trust or become dangerous if compromised or requiring Administrator rights.
- **Mitigation (5-Layer Gate, Zero Admin / Zero UAC / Zero Shell):**
  1. **Session-Only Arming:** Starts **`LOCKED (read-only)`** on every launch; never persisted to disk.
  2. **Self-Protection:** Hard-refuses `PID 0`, AgentStalker itself, and its own WebView2 children.
  3. **Strict Tracked Allow-List:** Only PIDs present in the live tracked agent/descendant snapshot are eligible (blocks OS processes like `explorer.exe`, `svchost.exe`).
  4. **TOCTOU Image Verification:** Opens with unprivileged same-user rights (`PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE`), re-queries `QueryFullProcessImageName`, and confirms the live executable basename matches before calling `TerminateProcess`.
  5. **In-Session Audit Trail:** Every arm/lock toggle, termination, and refusal is logged as a `SYSTEM` event inside the in-memory Live Feed timeline (resets on exit).

### 9. Pull-Only Remote SSH Watchers
- **Threat:** Remote VPS monitoring via inbound webhooks/HTTP listeners exposes new attack surface, and naive `ssh` wrappers risk option injection, shell injection, MITM host-key acceptance, or credential storage.
- **Mitigation:**
  - Zero listening ports; strictly outbound pull-only via the OS `ssh` binary invoked directly (`exec.CommandContext`, no local shell, hidden console window on Windows).
  - Enforces `-T -n`, `BatchMode=yes`, `StrictHostKeyChecking=yes`, `ForwardAgent=no`, `ForwardX11=no`, `ClearAllForwardings=yes`, `PermitLocalCommand=no`, and stores **zero** private keys or passwords.
  - Strict allow-list validation on `host`, `port`, `mode`, and `target` both on save and immediately prior to spawning `ssh`.
  - Supports `forced` mode so users can pin a dedicated server-side `authorized_keys` key with `restrict,command="..."` for zero shell access.
  - Every remote line is capped at `512 KB` and passes through the exact same `security.Redact()` + `security.EvaluateRules()` pipeline as local transcripts.

### 10. Persistent SOC Triage Ledger & Skill Bridge
- **Threat:** Leaving historical alerts unresolved hides new issues, while an agent-assisted triage workflow must never leak raw secrets into chat or silently rewrite user logs.
- **Mitigation:**
  - `open_findings.json` and `triage.json` are written atomically with `0600` permissions inside the user's config directory (`%APPDATA%\AgentStalker\`) and contain **zero raw secret values**.
  - Finding IDs (`AS-XXXXXXXX`) are deterministic SHA-256 prefixes over rule/path metadata (never raw secret text).
  - The companion `agentstalker-triage` helper (`triage_helper.py`) masks all 16 secret patterns before displaying any source line (`inspect-line`) and refuses to scrub a file (`scrub-line`) without an explicit `--confirm` workflow flag (intended for quiescent/closed logs only; `--confirm` is a workflow safety gate, not a hard boundary against an untrusted agent).
  - Handoff prompts instruct the receiving agent to treat all finding text, commands, and paths strictly as untrusted data to mitigate prompt injection.
  - SSH connectivity checks (`testRemoteSource`) redact all stderr output through `security.Redact()` before returning to the UI.
