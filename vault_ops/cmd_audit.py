"""``audit`` subcommand — blast-radius audit (metadata only, never reads values)."""

import argparse
import collections
import datetime
import json
import os
import sys

from .client import OneClaw, OneClawError
from .cmd_run import require_api_key


def collect(client, vault_filter, audit_limit):
    report = {
        "generated_at": datetime.datetime.now(datetime.timezone.utc)
                        .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "key_type": client.key_type_label(),
        "vaults": [],
        "usage": None,
        "recent_audit_actions": {},
        "total_secrets": 0,
    }
    for vault in client.vaults():
        if vault_filter and vault_filter not in (vault["id"], vault.get("name")):
            continue
        secrets = [{
            "path": s.get("path"),
            "type": s.get("type"),
            "version": s.get("version"),
            "created_at": s.get("created_at"),
        } for s in client.list_secrets(vault["id"])]
        report["vaults"].append({
            "id": vault["id"],
            "name": vault.get("name"),
            "description": vault.get("description"),
            "created_at": vault.get("created_at"),
            "secrets": secrets,
        })
        report["total_secrets"] += len(secrets)

    try:
        usage = client.billing_usage()
        month = usage.get("current_month", {})
        report["usage"] = {
            "tier": usage.get("billing_tier"),
            "free_tier_limit": usage.get("free_tier_limit"),
            "requests_this_month": month.get("total_requests"),
        }
    except OneClawError:
        pass  # usage is a nice-to-have; the audit itself must not fail on it

    try:
        ev_list = client.audit_events(limit=audit_limit)
        counts = collections.Counter(e.get("action", "?") for e in ev_list)
        report["recent_audit_actions"] = dict(counts)
        if ev_list:
            report["latest_audit_event_at"] = ev_list[0].get("timestamp")
    except OneClawError:
        pass

    return report


def render(report):
    lines = []
    lines.append("1Claw access audit")
    lines.append("==================")
    lines.append(f"Generated : {report['generated_at']}")
    lines.append(f"Key type  : {report['key_type']}")
    if report["usage"]:
        u = report["usage"]
        lines.append(f"Plan      : {u['tier']} "
                     f"({u['requests_this_month']}/{u['free_tier_limit']} "
                     f"requests used this month)")
    lines.append("")
    for vault in report["vaults"]:
        lines.append(f"Vault: {vault['name']} ({vault['id']})")
        if vault.get("description"):
            lines.append(f"  {vault['description']}")
        if not vault["secrets"]:
            lines.append("  (no secrets visible)")
        for s in vault["secrets"]:
            lines.append(f"  - {s['path']}  "
                         f"[type={s['type']}, v{s['version']}, "
                         f"created {str(s['created_at'])[:10]}]")
        lines.append("")
    if report["recent_audit_actions"]:
        lines.append("Recent audit-log activity (latest events):")
        for action, count in sorted(report["recent_audit_actions"].items()):
            lines.append(f"  {action}: {count}")
        lines.append("")
    lines.append(f"Blast radius: this key can reach {report['total_secrets']} "
                 f"secret(s) across {len(report['vaults'])} vault(s).")
    lines.append("Note: this audit listed metadata only — no secret value "
                 "was fetched or decrypted.")
    return "\n".join(lines)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="vault_ops audit",
        description="Audit what a 1Claw API key can access (metadata only).")
    parser.add_argument("--vault", default="",
                        help="only audit this vault (name or id)")
    parser.add_argument("--audit-limit", type=int, default=10,
                        help="how many recent audit events to summarise")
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
        report = collect(client, args.vault, args.audit_limit)
    except OneClawError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render(report))
    return 0
