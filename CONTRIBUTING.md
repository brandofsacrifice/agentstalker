# Contributing to AgentStalker

Thank you for helping improve **AgentStalker**.

## Development Setup

Requirements:
- **Go 1.22+** (Windows 10/11 with Edge WebView2 Runtime for GUI launches)
- `CGO_ENABLED=0` (pure Go only — no C toolchains, Node, Electron, or Python runtime dependencies)

```powershell
# Vet & run tests
$env:CGO_ENABLED = '0'
go vet ./...
go test -v ./...

# Build single stripped Windows executable
go build -trimpath -ldflags="-H=windowsgui -s -w -buildid=" -o dist/agentstalker.exe ./cmd/agentstalker

# Launch with mock data
.\dist\agentstalker.exe --demo
```

> **Note on Windows 11 Smart App Control:** Freshly compiled unsigned `.exe` and `%TEMP%\*.test.exe` binaries may be blocked locally. See [docs/CODE_SIGNING.md](docs/CODE_SIGNING.md). GitHub Actions (`windows-latest`) runs the full test suite automatically on every push and pull request.

## Mandatory Security Invariants

Every pull request must preserve these guarantees:
1. **Zero listening TCP/UDP ports** — no `net.Listen`, `http.ListenAndServe`, or localhost web servers.
2. **Zero unsafe DOM sinks** — `internal/ui/assets/app.js` must contain zero uses of `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, or `eval`. Use `document.createElement()` and `.textContent`.
3. **Mandatory redaction before storage** — all new adapters must route events through `Manager.Ingest()` so `security.Redact()` runs before ring-buffer storage or UI display.
4. **Zero `go-winloader` / reflective DLL loading** — build with the default `wailsapp/go-webview2` pure-Go native loader.
5. **No stored credentials** — never commit real tokens, IPs, personal paths, or SSH private keys. Test fixtures must use obviously fake/synthetic values.
6. **Strictly read-only defaults** — adapters open logs with `os.O_RDONLY` / SQLite `mode=ro&query_only=ON`. Remote SSH watchers remain pull-only with strict option/path validation.

## Adding a New Agent Adapter

1. Create `internal/adapters/<agent>.go` implementing `Run(ctx)` and `ScanOnce()`.
2. Read files strictly via `security.ReadNumberedLinesFrom` so `SourceLine` provenance stays exact.
3. Emit normalized `model.Event` records through `m.Ingest`.
4. Update source health telemetry via `m.store.SetSource` and session metadata via `m.store.UpsertSession`.
5. Register the adapter in `internal/adapters/manager.go` (`Start()` and `ScanOnce()`).
6. Add unit tests covering parsing and secret redaction in `internal/adapters/<agent>_test.go`.

## Pull Request Checklist
- `CGO_ENABLED=0 go vet ./...` passes
- `CGO_ENABLED=0 go test ./...` passes (verified in CI)
- Static XSS scan on `internal/ui/assets/app.js` returns 0 hits
- Docs updated if adding flags, config fields, or adapters
