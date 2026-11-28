"""``hello`` subcommand — agent fetches a greeting secret, masked, then shows audit."""

import argparse
import json
import os
import sys

from .client import OneClaw, OneClawError
from .cmd_run import require_api_key


def mask(value):
    """Show only the first and last two characters of a secret."""
    if len(value) <= 6:
        return "*" * len(value)
    return value[:2] + "*" * (len(value) - 4) + value[-2:]


def fetch_greeting(client, vault_name, path):
    """Fetch a secret; return (vault, secret_meta, value_str)."""
    vault = client.find_vault(vault_name)
    secret = client.get_secret(vault["id"], path)
    value = secret.get("value")
    if not isinstance(value, str):
        value = json.dumps(value)
    return vault, secret, value


def find_own_read_event(client, path, limit=10):
    """Return the most recent secret.read event for path, or None."""
    events = client.audit_events(limit=limit)
    mine = [e for e in events
            if e.get("action") == "secret.read"
            and (e.get("metadata") or {}).get("path") == path]
    return mine[0] if mine else None


def render_greeting(name, vault, secret, path, value):
    lines = []
    lines.append(f"Hello, {name}!")
    lines.append("")
    lines.append("I'm a tiny demo agent. I hold no hard-coded secrets — when I")
    lines.append("woke up, I fetched a greeting from a 1Claw vault at runtime:")
    lines.append("")
    lines.append(f"  vault        : {vault.get('name', vault['id'])}")
    lines.append(f"  secret path  : {secret.get('path', path)} "
                 f"(version {secret.get('version')})")
    lines.append(f"  value        : {mask(value)}  ({len(value)} chars, masked —")
    lines.append("                 the full value is never printed or stored)")
    lines.append("")
    lines.append(f'Personalised with that secret, my greeting to you is: '
                 f'"{mask(value)}, {name}!"')
    lines.append("")
    return "\n".join(lines)


def render_audit_event(event):
    digest = (event.get("integrity_hash") or "")[:12]
    lines = []
    lines.append("And the access was audited — 1Claw's log has this event:")
    lines.append(f"  action       : {event.get('action')}")
    lines.append(f"  timestamp    : {event.get('timestamp')}")
    lines.append(f"  actor        : {event.get('actor_type')} {event.get('actor_id')}")
    lines.append(f"  integrity    : sha256 {digest}… (hash-chained audit log)")
    return "\n".join(lines)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="vault_ops hello",
        description="Minimal agent demo: fetch a greeting secret from 1Claw.")
    parser.add_argument("--name", default="friend",
                        help="who the agent greets (default: friend)")
    parser.add_argument("--vault", default=os.environ.get("ONECLAW_VAULT", "default"),
                        help="vault name or id (default: 'default')")
    parser.add_argument("--path", default="examples/hello",
                        help="secret path to fetch (default: examples/hello)")
    return parser


def main(argv):
    parser = build_parser()
    args = parser.parse_args(argv)

    api_key = require_api_key()
    if api_key is None:
        return 2

    client = OneClaw(api_key)
    try:
        vault, secret, value = fetch_greeting(client, args.vault, args.path)
    except OneClawError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    print(render_greeting(args.name, vault, secret, args.path, value))

    try:
        event = find_own_read_event(client, args.path)
        if event:
            print(render_audit_event(event))
        else:
            print("(No matching audit event found in the latest events.)")
    except OneClawError as e:
        print(f"(Could not read the audit log back: {e})")
    return 0
