# Security Policy

## Reporting a Vulnerability

If you discover a security issue in AgentStalker (such as a secret redaction bypass, XSS vector, IPC path restriction bypass, or unintended network egress), please report it privately via GitHub Security Advisories instead of opening a public issue.

## Security Guarantees

- AgentStalker binds **zero listening TCP/UDP ports**; the offline WebView2 UI blocks all outbound browser requests (`403 Forbidden`).
- Local agent logs and SQLite databases are opened strictly read-only. Optional Remote SSH watchers are outbound pull-only over the OS `ssh` binary with zero stored keys or passwords.
- Local process termination starts **locked (read-only)** on every launch, requires session-only opt-in, runs with unprivileged same-user rights, and is never persisted to disk.
- AgentStalker sends zero telemetry and makes zero LLM calls.
