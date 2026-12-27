# Remote SSH Watchers (Pull-Only VPS Monitoring)

AgentStalker can monitor remote Linux agents (such as **Hermes**, systemd services, or any JSONL/log-producing agent on a VPS) **without opening any inbound ports**, **without running an agent daemon on the server**, and **without storing SSH keys or passwords** inside AgentStalker.

## How It Works
- **Pull-only over OS `ssh`:** AgentStalker executes your existing system `ssh` binary directly (`exec.CommandContext`, no local shell, hidden console window on Windows).
- **Hardened SSH flags (always enforced):**
  - `-T -n` (no TTY allocation, no stdin)
  - `BatchMode=yes` (never prompts for passwords)
  - `StrictHostKeyChecking=yes` (refuses unknown/changed host keys)
  - `ForwardAgent=no`, `ForwardX11=no`, `ClearAllForwardings=yes`, `PermitLocalCommand=no`
  - `ConnectTimeout=8`, `ServerAliveInterval=15`, `ServerAliveCountMax=3`
- **Strict input validation:** Host aliases, systemd unit names, and remote file paths are allow-listed both on save and again before spawning `ssh` (rejects leading `-`, `..`, quotes, semicolons, backticks, `$()`, and spaces).
- **Same redaction & rules pipeline:** Every streamed line passes through `security.Redact()` and `security.EvaluateRules()` before entering the ring buffer or UI. Lines are capped at `512 KB`.

## Supported Modes

### 1. `file` — Read-Only `tail -F`
Streams a remote `.log` or `.jsonl` file (supports leading `~/`, e.g. `~/.hermes/logs/agent.log` or `/var/log/agent/run.jsonl`).

### 2. `journald` — Read-Only systemd Stream
Streams a single systemd unit with `journalctl -u '<unit>' -n 120 -f -o json --no-pager`.

### 3. `forced` — Dedicated Forced-Command Key (Strongest Isolation)
For maximum least-privilege isolation on a VPS, create a dedicated SSH key with **no shell access** and pin it in the server's `~/.ssh/authorized_keys`:

```text
restrict,no-agent-forwarding,no-pty,no-port-forwarding,command="tail -n 120 -F -- /home/agent/.hermes/logs/agent.log" ssh-ed25519 AAAA... agentstalker-ro
```

Then configure the watcher in **5 SOURCES** (or `%APPDATA%\AgentStalker\config.json`) with `mode: "forced"` and leave **Remote Path / Unit** blank. Even if the monitoring machine were compromised, that key can do literally nothing except stream that single log file.

## Example `config.json` Entry
```json
{
  "remote_sources": [
    {
      "id": "remote-vps-agent",
      "name": "VPS Agent Log",
      "agent_type": "hermes",
      "host": "agent@vps.example.com",
      "mode": "file",
      "target": "~/.hermes/logs/agent.log",
      "enabled": true
    }
  ]
}
```

Make sure the remote host is already present in your `~/.ssh/known_hosts` (because `StrictHostKeyChecking=yes` refuses unknown hosts) and verify key-based auth works cleanly with:
```powershell
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes agent@vps.example.com "echo ok"
```
