"""``rotate-check`` subcommand — rotation / staleness report (metadata only)."""

import argparse
import datetime
import json
import sys

from .client import OneClaw, OneClawError
from .cmd_run import require_api_key


def _parse_created_at(value):
    """Parse an ISO-8601 timestamp; return None if missing or unparseable."""
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _age_days(created_at, now):
    """Whole-day age from created_at to now, or None if unknown."""
    created = _parse_created_at(created_at)
    if created is None:
        return None
    return (now - created).days


def _is_never_rotated(version):
    try:
        return int(version) <= 1
    except (TypeError, ValueError):
        return True


def collect(client, vault_filter, max_age_days, now=None):
    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=datetime.timezone.utc)
    else:
        now = now.astimezone(datetime.timezone.utc)

    report = {
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "max_age_days": max_age_days,
        "total_secrets": 0,
        "stale_count": 0,
        "never_rotated_count": 0,
        "vaults": [],
    }

    for vault in client.vaults():
        if vault_filter and vault_filter not in (vault["id"], vault.get("name")):
            continue
        flagged = []
        secrets = client.list_secrets(vault["id"])
        report["total_secrets"] += len(secrets)
        for secret in secrets:
            path = secret.get("path")
            version = secret.get("version")
            created_at = secret.get("created_at")
            age = _age_days(created_at, now)
            never_rotated = _is_never_rotated(version)
            stale = age is not None and age > max_age_days
            if not stale and not never_rotated:
                continue
            if stale:
                report["stale_count"] += 1
            if never_rotated:
                report["never_rotated_count"] += 1
            flagged.append({
                "path": path,
                "version": version,
                "created_at": created_at,
                "age_days": age,
                "stale": stale,
                "never_rotated": never_rotated,
            })
        report["vaults"].append({
            "id": vault["id"],
            "name": vault.get("name"),
            "flagged": flagged,
        })

    return report


def render(report):
    lines = []
    lines.append("1Claw rotation check")
    lines.append("====================")
    lines.append("Generated : %s" % report["generated_at"])
    lines.append("Threshold : max age %d days" % report["max_age_days"])
    lines.append("")
    for vault in report["vaults"]:
        lines.append("Vault: %s (%s)" % (vault["name"], vault["id"]))
        if not vault["flagged"]:
            lines.append("  (all secrets within rotation policy)")
        else:
            for s in vault["flagged"]:
                age = s["age_days"]
                age_str = "unknown" if age is None else "%dd" % age
                created = s.get("created_at")
                created_str = str(created)[:10] if created else "unknown"
                flags = []
                if s["stale"]:
                    flags.append("[STALE]")
                if s["never_rotated"]:
                    flags.append("[NEVER ROTATED]")
                lines.append(
                    "  - %s  age=%s  v%s  created %s  %s"
                    % (s["path"], age_str, s["version"], created_str,
                       " ".join(flags))
                )
        lines.append("")
    lines.append(
        "Rotation check: %d secret(s) checked, %d stale, %d never rotated."
        % (report["total_secrets"], report["stale_count"],
           report["never_rotated_count"])
    )
    return "\n".join(lines)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="vault_ops rotate-check",
        description="List secrets due for rotation (metadata only).")
    parser.add_argument("--vault", default="",
                        help="only check this vault (name or id)")
    parser.add_argument("--max-age-days", type=int, default=90,
                        help="flag secrets older than this many days (default: 90)")
    parser.add_argument("--json", action="store_true",
                        help="print the report as JSON")
    return parser


def main(argv):
    parser = build_parser()
    args = parser.parse_args(argv)

    api_key = require_api_key()
    if api_key is None:
        return 2

    client = OneClaw(api_key)
    try:
        report = collect(client, args.vault, args.max_age_days)
    except OneClawError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render(report))
    return 1 if report["stale_count"] else 0
