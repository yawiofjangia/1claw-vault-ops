"""Entry point: ``python3 -m vault_ops <subcommand> ...``."""

import sys

from . import __version__
from . import (
    cmd_access_review,
    cmd_audit,
    cmd_diff,
    cmd_hello,
    cmd_onboard,
    cmd_rotate,
    cmd_run,
    cmd_secret_watchdog,
)


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]

    usage = (
        "usage: python3 -m vault_ops "
        "{run,audit,hello,diff,onboard,rotate-check,"
        "secret-watchdog,access-review} ...\n"
        "       python3 -m vault_ops --version\n"
        "       python3 -m vault_ops --help"
    )

    if not argv or argv[0] in ("-h", "--help"):
        print("1claw-vault-ops %s — unified 1Claw vault CLI" % __version__)
        print()
        print(usage)
        print()
        print("Subcommands:")
        print("  run      Run a command with vault secrets injected as env vars")
        print("  audit    Blast-radius audit (metadata only, never reads values)")
        print("  hello    Fetch a greeting secret, masked, then show its audit event")
        print("  diff     Diff .env key names against vault secret names")
        print("  onboard  Agent onboarding runbook (check → audit → verify → run)")
        print("  rotate-check  List secrets due for rotation (metadata only)")
        print("  secret-watchdog  Prioritized rotation queue with risk scores")
        print("  access-review    Team access matrix → least-privilege violations")
        print()
        print("Run `python3 -m vault_ops <subcommand> --help` for flags.")
        return 0

    if argv[0] in ("-V", "--version"):
        print(__version__)
        return 0

    cmd, rest = argv[0], argv[1:]
    dispatch = {
        "run": cmd_run.main,
        "audit": cmd_audit.main,
        "hello": cmd_hello.main,
        "diff": cmd_diff.main,
        "onboard": cmd_onboard.main,
        "rotate-check": cmd_rotate.main,
        "secret-watchdog": cmd_secret_watchdog.main,
        "access-review": cmd_access_review.main,
    }
    handler = dispatch.get(cmd)
    if handler is None:
        print("error: unknown subcommand %r" % cmd, file=sys.stderr)
        print(usage, file=sys.stderr)
        return 2
    return handler(rest)


if __name__ == "__main__":
    sys.exit(main())
