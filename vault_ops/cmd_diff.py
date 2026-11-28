"""``diff`` subcommand — compare .env key NAMES vs vault secret names."""

import argparse
import json
import os
import sys

from .client import OneClaw, OneClawError
from .cmd_run import require_api_key
from .names import diff_keys, parse_env_file, vault_env_names


def render(report, vault_label, env_file):
    lines = []
    lines.append("1Claw env diff")
    lines.append("==============")
    lines.append(f"Env file : {env_file}")
    lines.append(f"Vault    : {vault_label}")
    lines.append("")

    def section(title, names):
        lines.append(f"{title} ({len(names)}):")
        if not names:
            lines.append("  (none)")
        else:
            for name in names:
                lines.append(f"  - {name}")
        lines.append("")

    section("Matched (in both)", report["matched"])
    section("Missing from vault (in .env only)", report["missing_from_vault"])
    section("Only in vault (not in .env)", report["only_in_vault"])
    lines.append("Note: names only — no secret or .env value was printed.")
    return "\n".join(lines)


def compute_diff(client, vault_name, env_file, prefix=""):
    """Return (vault, report) for the given env file vs vault secret names."""
    env_keys = parse_env_file(env_file)
    vault = client.find_vault(vault_name)
    secrets = client.list_secrets(vault["id"])
    vault_keys = vault_env_names(secrets, prefix)
    report = diff_keys(env_keys, vault_keys)
    return vault, report


def build_parser():
    parser = argparse.ArgumentParser(
        prog="vault_ops diff",
        description="Compare .env keys against 1Claw vault secret names.")
    parser.add_argument("--vault", default=os.environ.get("ONECLAW_VAULT", "default"),
                        help="vault name or id (default: 'default' or $ONECLAW_VAULT)")
    parser.add_argument("--env-file", default=".env",
                        help="path to the local .env file (default: .env)")
    parser.add_argument("--prefix", default="",
                        help="prefix applied when mapping vault paths to env names "
                             "(must match the prefix used with vault_ops run)")
    parser.add_argument("--json", action="store_true",
                        help="print the report as JSON")
    return parser


def main(argv):
    parser = build_parser()
    args = parser.parse_args(argv)

    if not os.path.isfile(args.env_file):
        print(f"error: env file not found: {args.env_file}", file=sys.stderr)
        return 2

    api_key = require_api_key()
    if api_key is None:
        return 2

    try:
        # Parse early so a bad file fails with exit 2 before any API call.
        parse_env_file(args.env_file)
    except OSError as e:
        print(f"error: cannot read {args.env_file}: {e}", file=sys.stderr)
        return 2

    client = OneClaw(api_key)
    try:
        vault, report = compute_diff(
            client, args.vault, args.env_file, prefix=args.prefix)
    except OneClawError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"error: cannot read {args.env_file}: {e}", file=sys.stderr)
        return 2

    vault_label = f"{vault.get('name', vault['id'])} ({vault['id']})"

    if args.json:
        out = {
            "env_file": args.env_file,
            "vault": {"id": vault["id"], "name": vault.get("name")},
            "prefix": args.prefix,
            **report,
        }
        print(json.dumps(out, indent=2))
    else:
        print(render(report, vault_label, args.env_file))

    if report["missing_from_vault"]:
        return 1
    return 0
