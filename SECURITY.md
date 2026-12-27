# Security Policy

## Reporting a Vulnerability

If you discover a security issue in AgentStalker (such as a secret redaction bypass, XSS vector, IPC path restriction bypass, or unintended network egress), please report it privately via GitHub Security Advisories instead of opening a public issue.

## Security Guarantees

- AgentStalker never opens network sockets.
- AgentStalker never executes shells or modifies agent files.
- AgentStalker never sends telemetry or calls LLMs.
