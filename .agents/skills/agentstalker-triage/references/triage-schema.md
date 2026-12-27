# AgentStalker Triage File Schemas

Both files live in the user's AgentStalker config directory (`%APPDATA%\AgentStalker\` on Windows, `~/.config/AgentStalker/` on Linux/macOS) with `0600` permissions. Raw secret values are **never** written to either file.

## `open_findings.json` (Written by AgentStalker)
```json
{
  "generated_at": "2026-12-27T17:00:00Z",
  "open_count": 1,
  "findings": [
    {
      "finding_id": "AS-1A2B3C4D",
      "kind": "cleartext_secret",
      "severity": "critical",
      "rule_id": "DISCORD_TOKEN",
      "title": "Cleartext Discord Bot Token detected in source log",
      "summary": "Raw credential pattern matched inside the source file (masked in AgentStalker UI, still present on disk).",
      "advice": "Store/rotate the credential in a password vault, scrub the raw value from the source line, then mark resolved.",
      "agent_type": "antigravity",
      "session_id": "...",
      "session_title": "...",
      "source_path": "C:\\path\\to\\transcript.jsonl",
      "source_line": 581,
      "event_id": 42,
      "timestamp": "2026-12-27T16:59:10Z",
      "count": 1
    }
  ]
}
```

## `triage.json` (Read/Written by AgentStalker & `agentstalker-triage`)
Valid `status` values:
- `resolved` — Fixed, vaulted/rotated, or remediated.
- `false_positive` — Verified benign / doc / test fixture / regex definition.
- `accepted_risk` — Intentional local action accepted by the user.

```json
{
  "updated_at": "2026-12-27T17:05:00Z",
  "resolutions": [
    {
      "finding_id": "AS-1A2B3C4D",
      "status": "resolved",
      "note": "Credential vaulted/rotated and scrubbed from source line",
      "resolved_by": "agentstalker-triage",
      "resolved_at": "2026-12-27T17:05:00Z",
      "rule_id": "DISCORD_TOKEN",
      "title": "Cleartext Discord Bot Token detected in source log",
      "severity": "critical",
      "source_path": "C:\\path\\to\\transcript.jsonl",
      "source_line": 581
    }
  ]
}
```

AgentStalker checks `triage.json` modification time/size every ~1.5 seconds and updates the UI live — clearing the Security Matrix toward **Inbox Zero** automatically when the skill records a resolution.
