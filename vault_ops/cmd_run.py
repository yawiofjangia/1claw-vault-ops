"""``run`` subcommand — inject vault secrets as env vars and exec a command."""

import argparse
import json
import os
import subprocess
import sys

from .client import OneClaw, OneClawError
from .names import env_name


def require_api_key():
    api_key = os.environ.get("ONECLAW_API_KEY", "").strip()
    if not api_key:
        print("error: set ONECLAW_API_KEY to your 1Claw API key "
              "(personal key or agent key — see README)", file=sys.stderr)
        return None
    return api_key


def fetch_injected(client, vault_name, prefix="", only=""):
    """Fetch secrets and return (vault, injected_env_dict). Values stay in memory."""
    vault = client.find_vault(vault_name)
    metas = client.list_secrets(vault["id"])
    only_set = {p.strip() for p in only.split(",") if p.strip()}
    injected = {}
    for meta in metas:
        path = meta["path"]
        if only_set and path not in only_set:
            continue
        secret = client.get_secret(vault["id"], path)
        value = secret.get("value")
        if not isinstance(value, str):
            value = json.dumps(value)
        injected[env_name(path, prefix)] = value
    return vault, injected


def run_with_secrets(command, injected, vault):
    """Print injected NAMES to stderr, run command, return child exit code."""
    names = ", ".join(sorted(injected)) or "(none)"
    print(f"1claw-env-run: injected {len(injected)} secret(s) from 1Claw vault "
          f"'{vault.get('name', vault['id'])}': {names}", file=sys.stderr)

    env = dict(os.environ)
    env.update(injected)
    try:
        result = subprocess.run(command, env=env)
    except FileNotFoundError:
        print(f"error: command not found: {command[0]}", file=sys.stderr)
        return 127
    return result.returncode


def build_parser():
    parser = argparse.ArgumentParser(
        prog="vault_ops run",
        description="Run a command with 1Claw vault secrets as env vars.")
    parser.add_argument("--vault", default=os.environ.get("ONECLAW_VAULT", "default"),
                        help="vault name or id (default: 'default' or $ONECLAW_VAULT)")
    parser.add_argument("--prefix", default="",
                        help="prefix added to every injected variable name")
    parser.add_argument("--only", default="",
                        help="comma-separated secret paths to inject (default: all)")
    return parser


def main(argv):
    if "--" in argv:
        sep = argv.index("--")
        own_args, command = argv[:sep], argv[sep + 1:]
    else:
        own_args, command = argv, []

    parser = build_parser()
    args = parser.parse_args(own_args)

    if not command:
        parser.print_usage(sys.stderr)
        print("error: no command given (put it after --)", file=sys.stderr)
        return 2

    api_key = require_api_key()
    if api_key is None:
        return 2

    client = OneClaw(api_key)
    try:
        vault, injected = fetch_injected(
            client, args.vault, prefix=args.prefix, only=args.only)
    except OneClawError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    return run_with_secrets(command, injected, vault)
