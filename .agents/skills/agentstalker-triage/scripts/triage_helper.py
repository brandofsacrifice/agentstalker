#!/usr/bin/env python3
"""Zero-dependency SOC triage helper for AgentStalker.

Reads %APPDATA%\\AgentStalker\\open_findings.json, masks secrets before displaying
source lines, surgically scrubs confirmed secret lines while preserving JSONL validity,
and atomically writes dispositions to %APPDATA%\\AgentStalker\\triage.json.

SECURITY INVARIANT: Never prints raw secret values to stdout or stderr.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

VALID_STATUSES = ("resolved", "false_positive", "accepted_risk")

# Mirrors AgentStalker's 16 secret detectors (internal/security/redact.go).
SECRET_RULES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "PRIVATE_KEY_PEM",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S),
        "{tag}",
    ),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"), "{tag}"),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"), "{tag}"),
    (
        "GITHUB_TOKEN",
        re.compile(r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b"),
        "{tag}",
    ),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "{tag}"),
    (
        "AWS_SECRET_KEY",
        re.compile(r"(?i)((?:aws_secret_access_key|aws_secret_key|secret_access_key)\s*[\"']?\s*[:=]\s*[\"']?)([A-Za-z0-9/+=]{40})([\"']?)"),
        "group2_wrap",
    ),
    ("STRIPE_KEY", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b"), "{tag}"),
    ("HUGGINGFACE_TOKEN", re.compile(r"\bhf_[A-Za-z0-9]{25,}\b"), "{tag}"),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35,45}\b"), "{tag}"),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "{tag}"),
    (
        "DISCORD_TOKEN",
        re.compile(r"\b[MN][A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}\b"),
        "{tag}",
    ),
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "{tag}"),
    (
        "BEARER_HEADER",
        re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)([A-Za-z0-9._~+/=-]{12,})"),
        "group2",
    ),
    (
        "URL_CREDENTIALS",
        re.compile(r"(?i)([a-z][a-z0-9+.-]*://[^/\s:@]{1,64}:)([^@\s/]{4,})(@)"),
        "url_group2",
    ),
    (
        "WEBHOOK_URL",
        re.compile(
            r"(?i)https://(?:discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+|hooks\.slack\.com/services/[A-Za-z0-9/_-]+)"
        ),
        "{tag}",
    ),
]

GENERIC_SECRET_RE = re.compile(
    r"(?i)((?:api[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|refresh[_-]?token|secret[_-]?key|password|passwd|private[_-]?key|x-api-key)\s*[\"']?\s*[:=]\s*[\"']?)([A-Za-z0-9_/+.\-]{12,})([\"']?)"
)
IDENT_SNAKE_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*_[a-zA-Z0-9_]+$")
FIXTURE_NEEDLES = (
    "1234567890",
    "abcdefghij",
    "demofake",
    "fakekey",
    "example",
    "placeholder",
    "00000000",
    "xxxxxxxx",
)


def config_dir() -> Path:
    override = os.environ.get("AGENTSTALKER_CONFIG_DIR", "").strip()
    if override:
        return Path(override)
    if os.name == "nt":
        appdata = os.environ.get("APPDATA", "")
        if appdata:
            return Path(appdata) / "AgentStalker"
    xdg = os.environ.get("XDG_CONFIG_HOME", "")
    if xdg:
        return Path(xdg) / "AgentStalker"
    return Path.home() / ".config" / "AgentStalker"


def shannon_entropy(val: str) -> float:
    if not val:
        return 0.0
    freq: dict[str, int] = {}
    for ch in val:
        freq[ch] = freq.get(ch, 0) + 1
    total = float(len(val))
    return -sum((c / total) * math.log2(c / total) for c in freq.values())


def has_digit(val: str) -> bool:
    return any("0" <= ch <= "9" for ch in val)


def is_synthetic(val: str) -> bool:
    low = val.lower()
    return any(n in low for n in FIXTURE_NEEDLES)


def scrub_text(text: str, replacement_mode: str = "redact") -> tuple[str, list[str]]:
    """Return (scrubbed_text, matched_rule_types).

    replacement_mode:
      - "redact" -> "[REDACTED:<TYPE>]" (for safe inspection)
      - "scrub"  -> "[SCRUBBED_BY_USER]" (for user-confirmed log cleanup)
    """
    matched: list[str] = []
    out = text

    for rule_type, pattern, mode in SECRET_RULES:
        def _rep(m: re.Match[str], rt: str = rule_type, md: str = mode) -> str:
            if md == "group2":
                secret_val = m.group(2)
                if "SCRUBBED_BY_USER" in secret_val or "REDACTED" in secret_val:
                    return m.group(0)
                if is_synthetic(secret_val):
                    return m.group(1) + f"[TEST_FIXTURE:{rt}]"
                matched.append(rt)
                tag = "[SCRUBBED_BY_USER]" if replacement_mode == "scrub" else f"[REDACTED:{rt}]"
                return m.group(1) + tag
            if md == "url_group2":
                secret_val = m.group(2)
                if "SCRUBBED_BY_USER" in secret_val or "REDACTED" in secret_val or "TEST_FIXTURE" in secret_val:
                    return m.group(0)
                if is_synthetic(secret_val):
                    return m.group(1) + f"[TEST_FIXTURE:{rt}]" + m.group(3)
                matched.append(rt)
                tag = "[SCRUBBED_BY_USER]" if replacement_mode == "scrub" else f"[REDACTED:{rt}]"
                return m.group(1) + tag + m.group(3)
            if md == "group2_wrap":
                secret_val = m.group(2)
                if "SCRUBBED_BY_USER" in secret_val or "REDACTED" in secret_val or "TEST_FIXTURE" in secret_val:
                    return m.group(0)
                if is_synthetic(secret_val):
                    return m.group(1) + f"[TEST_FIXTURE:{rt}]" + m.group(3)
                matched.append(rt)
                tag = "[SCRUBBED_BY_USER]" if replacement_mode == "scrub" else f"[REDACTED:{rt}]"
                return m.group(1) + tag + m.group(3)
            raw = m.group(0)
            if is_synthetic(raw):
                return f"[TEST_FIXTURE:{rt}]"
            matched.append(rt)
            return "[SCRUBBED_BY_USER]" if replacement_mode == "scrub" else f"[REDACTED:{rt}]"

        out = pattern.sub(_rep, out)

    def _rep_generic(m: re.Match[str]) -> str:
        val = m.group(2)
        up = val.upper()
        if (
            "REDACTED" in up
            or "TEST_FIXTURE" in up
            or "SCRUBBED_BY_USER" in up
            or up.startswith(("EXAMPLE", "YOUR_", "PLACEHOLDER"))
            or val.startswith(("$", "<"))
        ):
            return m.group(0)
        if IDENT_SNAKE_RE.match(val) and not has_digit(val):
            return m.group(0)
        if shannon_entropy(val) < 3.25 and not (len(val) >= 16 and has_digit(val)):
            return m.group(0)
        if is_synthetic(val):
            return m.group(1) + "[TEST_FIXTURE:GENERIC_SECRET]" + m.group(3)
        matched.append("GENERIC_SECRET")
        tag = "[SCRUBBED_BY_USER]" if replacement_mode == "scrub" else "[REDACTED:GENERIC_SECRET]"
        return m.group(1) + tag + m.group(3)

    out = GENERIC_SECRET_RE.sub(_rep_generic, out)
    return out, sorted(set(matched))


def scrub_json_value(obj: Any, replacement_mode: str) -> tuple[Any, list[str]]:
    hits: list[str] = []
    if isinstance(obj, str):
        new_s, matched = scrub_text(obj, replacement_mode)
        hits.extend(matched)
        return new_s, hits
    if isinstance(obj, list):
        new_list = []
        for item in obj:
            v, m = scrub_json_value(item, replacement_mode)
            new_list.append(v)
            hits.extend(m)
        return new_list, hits
    if isinstance(obj, dict):
        new_dict = {}
        for k, v in obj.items():
            nv, m = scrub_json_value(v, replacement_mode)
            new_dict[k] = nv
            hits.extend(m)
        return new_dict, hits
    return obj, hits


def load_triage(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"updated_at": "", "resolutions": []}
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        return {"updated_at": "", "resolutions": []}
    if not isinstance(data.get("resolutions"), list):
        data["resolutions"] = []
    return data


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
            fh.write("\n")
        try:
            os.chmod(tmp_name, 0o600)
        except OSError:
            pass
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def cmd_list(_: argparse.Namespace) -> int:
    cdir = config_dir()
    snap_path = cdir / "open_findings.json"
    triage_path = cdir / "triage.json"
    triage_data = load_triage(triage_path)
    resolved_ids = {
        str(r.get("finding_id", "")).upper()
        for r in triage_data.get("resolutions", [])
        if r.get("finding_id")
    }

    if not snap_path.exists():
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": f"No open_findings.json snapshot found at {snap_path}. Launch AgentStalker or run agentstalker.exe --triage-list first.",
                    "resolved_count": len(resolved_ids),
                    "open_count": 0,
                    "findings": [],
                },
                indent=2,
            )
        )
        return 1

    with snap_path.open("r", encoding="utf-8") as fh:
        snap = json.load(fh)
    raw_findings = snap.get("findings", [])
    open_findings = [
        f for f in raw_findings if str(f.get("finding_id", "")).upper() not in resolved_ids
    ]
    print(
        json.dumps(
            {
                "ok": True,
                "generated_at": snap.get("generated_at", ""),
                "snapshot_path": str(snap_path),
                "triage_path": str(triage_path),
                "open_count": len(open_findings),
                "resolved_count": len(resolved_ids),
                "findings": open_findings,
            },
            indent=2,
        )
    )
    return 0


def cmd_inspect_line(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.is_file():
        print(json.dumps({"ok": False, "error": f"File not found: {target}"}), file=sys.stderr)
        return 1
    line_no = int(args.line)
    if line_no < 1:
        print(json.dumps({"ok": False, "error": "Line number must be >= 1"}), file=sys.stderr)
        return 1

    with target.open("r", encoding="utf-8", errors="replace") as fh:
        lines = fh.readlines()
    if line_no > len(lines):
        print(json.dumps({"ok": False, "error": f"Line {line_no} exceeds file length ({len(lines)})"}), file=sys.stderr)
        return 1

    raw = lines[line_no - 1].rstrip("\r\n")
    is_jsonl = target.suffix.lower() == ".jsonl"
    matched_types: list[str] = []
    if is_jsonl and raw.lstrip().startswith("{"):
        try:
            obj = json.loads(raw)
            masked_obj, matched_types = scrub_json_value(obj, "redact")
            masked_line = json.dumps(masked_obj, ensure_ascii=False)
        except json.JSONDecodeError:
            masked_line, matched_types = scrub_text(raw, "redact")
    else:
        masked_line, matched_types = scrub_text(raw, "redact")

    preview = masked_line[:2000]
    if len(masked_line) > 2000:
        preview += "… [truncated]"
    print(
        json.dumps(
            {
                "ok": True,
                "path": str(target),
                "line": line_no,
                "secret_types_detected": sorted(set(matched_types)),
                "masked_preview": preview,
            },
            indent=2,
        )
    )
    return 0


def cmd_scrub_line(args: argparse.Namespace) -> int:
    if not args.confirm:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": "Refusing to modify log file without --confirm (wait for explicit user confirmation after vaulting/rotating the credential).",
                }
            ),
            file=sys.stderr,
        )
        return 1

    target = Path(args.path)
    if not target.is_file():
        print(json.dumps({"ok": False, "error": f"File not found: {target}"}), file=sys.stderr)
        return 1
    line_no = int(args.line)
    if line_no < 1:
        print(json.dumps({"ok": False, "error": "Line number must be >= 1"}), file=sys.stderr)
        return 1

    with target.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        lines = fh.readlines()
    if line_no > len(lines):
        print(json.dumps({"ok": False, "error": f"Line {line_no} exceeds file length ({len(lines)})"}), file=sys.stderr)
        return 1

    orig = lines[line_no - 1]
    ending = "\r\n" if orig.endswith("\r\n") else ("\n" if orig.endswith("\n") else "")
    body = orig[:-len(ending)] if ending else orig

    is_jsonl = target.suffix.lower() == ".jsonl"
    if is_jsonl and body.lstrip().startswith("{"):
        obj = json.loads(body)
        scrubbed_obj, matched_types = scrub_json_value(obj, "scrub")
        new_body = json.dumps(scrubbed_obj, ensure_ascii=False)
        # Verify JSONL line parses cleanly and has zero remaining secret matches.
        verify_obj = json.loads(new_body)
        _, remaining = scrub_json_value(verify_obj, "redact")
    else:
        new_body, matched_types = scrub_text(body, "scrub")
        _, remaining = scrub_text(new_body, "redact")

    if not matched_types:
        print(
            json.dumps(
                {
                    "ok": True,
                    "path": str(target),
                    "line": line_no,
                    "changed": False,
                    "scrubbed_types": [],
                    "remaining_secret_hits": len(remaining),
                },
                indent=2,
            )
        )
        return 0

    lines[line_no - 1] = new_body + ending
    fd, tmp_name = tempfile.mkstemp(prefix=target.name + ".", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.writelines(lines)
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

    print(
        json.dumps(
            {
                "ok": True,
                "path": str(target),
                "line": line_no,
                "changed": True,
                "scrubbed_types": sorted(set(matched_types)),
                "remaining_secret_hits": len(remaining),
            },
            indent=2,
        )
    )
    return 0


def cmd_resolve(args: argparse.Namespace) -> int:
    fid = args.finding_id.strip().upper()
    if not fid:
        print(json.dumps({"ok": False, "error": "finding_id is required"}), file=sys.stderr)
        return 1
    status = args.status.strip().lower()
    if status not in VALID_STATUSES:
        print(json.dumps({"ok": False, "error": f"status must be one of {VALID_STATUSES}"}), file=sys.stderr)
        return 1

    triage_path = config_dir() / "triage.json"
    data = load_triage(triage_path)
    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    entry = {
        "finding_id": fid,
        "status": status,
        "note": args.note or "",
        "resolved_by": args.by or "agentstalker-triage",
        "resolved_at": now_iso,
        "rule_id": args.rule_id or "",
        "title": args.title or "",
        "severity": args.severity or "",
        "source_path": args.source_path or "",
        "source_line": int(args.source_line or 0),
    }
    resolutions = [
        r for r in data.get("resolutions", []) if str(r.get("finding_id", "")).upper() != fid
    ]
    resolutions.insert(0, entry)
    data["updated_at"] = now_iso
    data["resolutions"] = resolutions
    atomic_write_json(triage_path, data)
    print(json.dumps({"ok": True, "triage_path": str(triage_path), "resolution": entry}, indent=2))
    return 0


def cmd_reopen(args: argparse.Namespace) -> int:
    fid = args.finding_id.strip().upper()
    triage_path = config_dir() / "triage.json"
    data = load_triage(triage_path)
    before = data.get("resolutions", [])
    after = [r for r in before if str(r.get("finding_id", "")).upper() != fid]
    if len(after) == len(before):
        print(json.dumps({"ok": False, "error": f"Finding {fid} is not currently resolved"}), file=sys.stderr)
        return 1
    data["updated_at"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    data["resolutions"] = after
    atomic_write_json(triage_path, data)
    print(json.dumps({"ok": True, "triage_path": str(triage_path), "reopened": fid}, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="AgentStalker zero-dependency SOC triage helper")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="List open findings from open_findings.json filtered against triage.json")

    insp = sub.add_parser("inspect-line", help="Safely inspect a flagged source line with secrets masked")
    insp.add_argument("path")
    insp.add_argument("line", type=int)

    sc = sub.add_parser("scrub-line", help="Surgically replace detected secret(s) on a line with [SCRUBBED_BY_USER]")
    sc.add_argument("path")
    sc.add_argument("line", type=int)
    sc.add_argument("--confirm", action="store_true", help="Required after user vaults/rotates the secret")

    res = sub.add_parser("resolve", help="Persist a finding disposition to triage.json")
    res.add_argument("finding_id")
    res.add_argument("--status", default="resolved", choices=VALID_STATUSES)
    res.add_argument("--note", default="")
    res.add_argument("--by", default="agentstalker-triage")
    res.add_argument("--rule-id", default="")
    res.add_argument("--title", default="")
    res.add_argument("--severity", default="")
    res.add_argument("--source-path", default="")
    res.add_argument("--source-line", type=int, default=0)

    ro = sub.add_parser("reopen", help="Remove a finding resolution so it reappears in Open triage")
    ro.add_argument("finding_id")
    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    dispatch = {
        "list": cmd_list,
        "inspect-line": cmd_inspect_line,
        "scrub-line": cmd_scrub_line,
        "resolve": cmd_resolve,
        "reopen": cmd_reopen,
    }
    return dispatch[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
