# Claude Code Guard

The NullIris app reads logs, so it reports an action after it has happened. The guard is an optional [Claude Code hook](https://code.claude.com/docs/en/hooks) that checks each command **before** it runs, using the same rules as the app, including your own `critical` watch rules.

| Mode | On a critical match |
| :--- | :--- |
| `--guard ask` | Claude Code asks you to confirm (recommended) |
| `--guard deny` | The command is refused, and Claude is told which rule matched |

Anything that is not critical passes through untouched. The guard never approves a command, so your normal Claude Code permissions still apply.

## Setup

Add this to `%USERPROFILE%\.claude\settings.json`, with the full path to your `nulliris.exe`. If the file already has a `hooks` section, merge it.

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell",
        "hooks": [
          {
            "type": "command",
            "command": "C:\\path\\to\\nulliris.exe",
            "args": ["--guard", "ask"],
            "timeout": 10
          }
        ]
      }
    ]
  }
}
```

If the guard itself fails or times out, Claude Code continues without it. To block instead, add `"onFailure": "block"` next to `timeout` (needs Claude Code 2.1.295 or newer).

To remove the guard, delete that block.

## Limits

This is a pattern check, not a sandbox. It catches accidents and common attack shapes. A determined agent can get around it, for example by writing a script to disk and running that. It covers Claude Code only, and sees only the text of the command, not what it will do.

It can also ask about harmless commands. A script that only contains a dangerous command as text, such as one that writes a test file, looks the same as one that runs it. That is why `ask` is recommended over `deny`.
