"""``onboard`` subcommand — agent onboarding runbook (check → audit → verify → run)."""

import argparse
import json
import os
import sys

from .client import OneClaw, OneClawError
from .cmd_audit import collect
from .cmd_diff import compute_diff
from .cmd_hello import fetch_greeting, find_own_read_event, mask
from .cmd_run import fetch_injected, require_api_key, run_with_secrets


def step_check(client, vault_name, env_file, prefix=""):
    """Step 1 CHECK: diff .env.example against the vault.

    Fails if any key in the env file is missing from the vault.
    Returns a result dict: {ok, name, detail, report?, vault?}.
    """
    result = {"name": "CHECK", "ok": False, "detail": ""}
    try:
        vault, report = compute_diff(client, vault_name, env_file, prefix=prefix)
    except OneClawError as e:
        result["detail"] = str(e)
        return result
    except OSError as e:
        result["detail"] = "cannot read %s: %s" % (env_file, e)
        return result

    result["vault"] = vault
    result["report"] = report
    missing = report["missing_from_vault"]
    if missing:
        result["detail"] = (
            "missing from vault: %s" % ", ".join(missing))
        result["ok"] = False
    else:
        result["detail"] = (
            "all %d env key(s) present in vault '%s'"
            % (len(report["matched"]), vault.get("name", vault["id"])))
        result["ok"] = True
    return result


def step_audit(client, vault_name, max_secrets=10):
    """Step 2 AUDIT: blast-radius of the key.

    Warns (ok=False with warn semantics handled by caller as non-fatal? No —
    the runbook: warn, not fail, if over limit). Returns result with
    ``ok`` always True for orchestration purposes when the audit itself
    succeeds; ``over_limit`` flags the warning; ``failed`` for hard errors.
    """
    result = {
        "name": "AUDIT",
        "ok": True,
        "detail": "",
        "over_limit": False,
        "total_secrets": 0,
        "vault_count": 0,
    }
    try:
        report = collect(client, vault_name, audit_limit=10)
    except OneClawError as e:
        result["ok"] = False
        result["detail"] = str(e)
        return result

    total = report["total_secrets"]
    vault_count = len(report["vaults"])
    result["total_secrets"] = total
    result["vault_count"] = vault_count
    result["report"] = report

    if total > max_secrets:
        result["over_limit"] = True
        result["detail"] = (
            "blast radius WARNING: key can reach %d secret(s) across %d vault(s) "
            "(max-secrets=%d) — consider a scoped agent key"
            % (total, vault_count, max_secrets))
        # Warn, not fail — ok stays True so the runbook continues.
        result["ok"] = True
        result["warned"] = True
    else:
        result["detail"] = (
            "blast radius OK: key can reach %d secret(s) across %d vault(s) "
            "(limit %d)" % (total, vault_count, max_secrets))
        result["warned"] = False
    return result


def step_verify(client, vault_name, path="examples/hello"):
    """Step 3 VERIFY: runtime fetch + confirm secret.read in audit log."""
    result = {"name": "VERIFY", "ok": False, "detail": "", "masked": None}
    try:
        vault, secret, value = fetch_greeting(client, vault_name, path)
    except OneClawError as e:
        result["detail"] = "fetch failed: %s" % e
        return result

    result["masked"] = mask(value)
    result["length"] = len(value)
    result["vault"] = vault
    result["secret"] = {
        "path": secret.get("path", path),
        "version": secret.get("version"),
    }

    try:
        event = find_own_read_event(client, path)
    except OneClawError as e:
        result["detail"] = (
            "fetched %s (%d chars, masked %s) but could not read audit log: %s"
            % (path, len(value), mask(value), e))
        result["ok"] = False
        return result

    if event:
        result["ok"] = True
        result["event"] = {
            "action": event.get("action"),
            "timestamp": event.get("timestamp"),
            "actor_type": event.get("actor_type"),
            "actor_id": event.get("actor_id"),
        }
        result["detail"] = (
            "fetched %s masked=%s (%d chars); secret.read audited at %s"
            % (path, mask(value), len(value), event.get("timestamp")))
    else:
        result["ok"] = False
        result["detail"] = (
            "fetched %s masked=%s (%d chars) but no matching secret.read "
            "event in latest audit log" % (path, mask(value), len(value)))
    return result


def default_probe_command(prefix=""):
    """Shell one-liner: prove injected vars exist by length only, never values."""
    # EXAMPLES_HELLO is the default demo secret mapped from examples/hello.
    var = prefix + "EXAMPLES_HELLO"
    return [
        "sh", "-c",
        'if [ -n "$%s" ]; then echo "probe: %s is set (len=${#%s})"; '
        'else echo "probe: %s is NOT set" >&2; exit 1; fi'
        % (var, var, var, var),
    ]


def step_run(client, vault_name, prefix="", only="", command=None):
    """Step 4 RUN: inject secrets and run a probe command."""
    result = {"name": "RUN", "ok": False, "detail": ""}
    if command is None:
        command = default_probe_command(prefix)

    try:
        vault, injected = fetch_injected(
            client, vault_name, prefix=prefix, only=only)
    except OneClawError as e:
        result["detail"] = "inject failed: %s" % e
        return result

    names = sorted(injected)
    result["injected_names"] = names
    code = run_with_secrets(command, injected, vault)
    result["exit_code"] = code
    if code == 0:
        result["ok"] = True
        result["detail"] = (
            "probe exited 0; injected %d secret(s): %s"
            % (len(names), ", ".join(names) or "(none)"))
    else:
        result["ok"] = False
        result["detail"] = (
            "probe exited %d; injected %d secret(s): %s"
            % (code, len(names), ", ".join(names) or "(none)"))
    return result


def run_onboard(client, vault_name, env_file, prefix="", path="examples/hello",
                max_secrets=10, skip_run=False):
    """Run the full onboarding checklist. Returns (passed: bool, steps: list)."""
    steps = []

    check = step_check(client, vault_name, env_file, prefix=prefix)
    steps.append(check)
    if not check["ok"]:
        return False, steps

    audit = step_audit(client, vault_name, max_secrets=max_secrets)
    steps.append(audit)
    # Audit warn does not fail; only hard failure (ok=False) stops us.
    if not audit["ok"]:
        return False, steps

    verify = step_verify(client, vault_name, path=path)
    steps.append(verify)
    if not verify["ok"]:
        return False, steps

    if skip_run:
        return True, steps

    run = step_run(client, vault_name, prefix=prefix)
    steps.append(run)
    if not run["ok"]:
        return False, steps

    return True, steps


def render_checklist(steps, passed):
    lines = []
    lines.append("Agent onboarding checklist")
    lines.append("==========================")
    for i, step in enumerate(steps, 1):
        if step.get("warned"):
            status = "WARN"
        elif step["ok"]:
            status = "PASS"
        else:
            status = "FAIL"
        lines.append("%d. [%s] %s — %s" % (i, status, step["name"], step["detail"]))
    lines.append("")
    lines.append("Result: %s" % ("ALL PASSED" if passed else "FAILED"))
    return "\n".join(lines)


def steps_as_json(steps, passed):
    out_steps = []
    for step in steps:
        entry = {
            "name": step["name"],
            "ok": step["ok"],
            "detail": step["detail"],
        }
        if step.get("warned"):
            entry["warned"] = True
        if "over_limit" in step:
            entry["over_limit"] = step["over_limit"]
            entry["total_secrets"] = step.get("total_secrets")
        if "masked" in step and step["masked"] is not None:
            entry["masked"] = step["masked"]
            entry["length"] = step.get("length")
        if "injected_names" in step:
            entry["injected_names"] = step["injected_names"]
            entry["exit_code"] = step.get("exit_code")
        if "report" in step and step["name"] == "CHECK":
            entry["missing_from_vault"] = step["report"].get("missing_from_vault")
            entry["matched"] = step["report"].get("matched")
        out_steps.append(entry)
    return {"passed": passed, "steps": out_steps}


def build_parser():
    parser = argparse.ArgumentParser(
        prog="vault_ops onboard",
        description="Agent onboarding runbook: check → audit → verify → run.")
    parser.add_argument("--vault", default=os.environ.get("ONECLAW_VAULT", "default"),
                        help="vault name or id (default: 'default' or $ONECLAW_VAULT)")
    parser.add_argument("--env-file", default="demo/.env.example",
                        help="path to .env.example (default: demo/.env.example)")
    parser.add_argument("--prefix", default="",
                        help="prefix applied when mapping vault paths to env names")
    parser.add_argument("--path", default="examples/hello",
                        help="greeting secret path (default: examples/hello)")
    parser.add_argument("--max-secrets", type=int, default=10,
                        help="blast-radius warn threshold (default: 10)")
    parser.add_argument("--json", action="store_true",
                        help="print a machine-readable checklist")
    parser.add_argument("--skip-run", action="store_true",
                        help="stop after step 3 (skip the probe run)")
    return parser


def main(argv):
    parser = build_parser()
    args = parser.parse_args(argv)

    if not os.path.isfile(args.env_file):
        print(f"error: env file not found: {args.env_file}", file=sys.stderr)
        return 1

    api_key = require_api_key()
    if api_key is None:
        return 2

    client = OneClaw(api_key)
    try:
        passed, steps = run_onboard(
            client,
            vault_name=args.vault,
            env_file=args.env_file,
            prefix=args.prefix,
            path=args.path,
            max_secrets=args.max_secrets,
            skip_run=args.skip_run,
        )
    except OneClawError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(steps_as_json(steps, passed), indent=2))
    else:
        print(render_checklist(steps, passed))

    return 0 if passed else 1
