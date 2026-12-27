## Summary
Describe what changed and why.

## Security Invariants Checklist
- [ ] Zero listening TCP/UDP ports (`net.Listen` / `http.ListenAndServe` not added)
- [ ] Zero unsafe DOM sinks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`)
- [ ] All ingested events pass through `security.Redact()` before storage/display
- [ ] Zero real credentials, personal paths, or private IPs in diff or screenshots
- [ ] `CGO_ENABLED=0 go vet ./...` and unit tests pass
