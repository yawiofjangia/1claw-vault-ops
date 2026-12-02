"""CLI: ``python3 -m vault_ops access-review ...``."""

import argparse
import os
import sys

from .access_review.collect import collect_access, parse_timestamp
from .access_review.fixtures import DEFAULT_FIXTURE, FixtureClient
from .access_review.report import build_report, render_console, to_json, write_reports
from .access_review.violations import analyze_violations
from .client import OneClaw, OneClawError


def _env_int(name, default):
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        raise SystemExit("error: %s must be an integer, got %r" % (name, raw))


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python3 -m vault_ops access-review",
        description=(
            "Pull a 1Claw vault access picture, flag least-privilege "
            "violations, and emit Markdown/JSON access-review reports "
            "with an owner sign-off checklist."
        ),
    )
    parser.add_argument(
        "--vault", default=os.environ.get("ONECLAW_VAULT", "").strip(),
        help="only review this vault (name or id); default: all / $ONECLAW_VAULT",
    )
    parser.add_argument(
        "--dormant-after-days", type=int, default=None,
        help="flag grants unused for >= N days "
             "(default: $DORMANT_AFTER_DAYS or 90)",
    )
    parser.add_argument(
        "--audit-limit", type=int, default=100,
        help="max audit events to pull for usage evidence (default: 100)",
    )
    parser.add_argument(
        "--out-dir", default="reports",
        help="directory for Markdown/JSON reports (default: reports/)",
    )
    parser.add_argument(
        "--demo", action="store_true",
        help="run against labelled fixture data (no API key, no network)",
    )
    parser.add_argument(
        "--fixture", default="",
        help="path to a fixture JSON snapshot (implies --demo)",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="review and print the console report, but do not write report files",
    )
    parser.add_argument(
        "--json", action="store_true",
        help="print the full JSON report to stdout instead of the console view",
    )
    parser.add_argument(
        "--fail-on-violations", action="store_true",
        help="exit 1 when any least-privilege violation is found (CI gate)",
    )
    return parser


def require_api_key():
    api_key = os.environ.get("ONECLAW_API_KEY", "").strip()
    if not api_key:
        print(
            "error: set ONECLAW_API_KEY to your 1Claw API key, "
            "or pass --demo to use fixture data",
            file=sys.stderr,
        )
        return None
    return api_key


def _resolve_now(fixture_client):
    if fixture_client is None:
        return None
    fixed = fixture_client.data.get("fixed_now")
    if not fixed:
        return None
    return parse_timestamp(fixed)


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    dormant_after = args.dormant_after_days
    if dormant_after is None:
        dormant_after = _env_int("DORMANT_AFTER_DAYS", 90)
    if dormant_after < 1:
        print("error: --dormant-after-days must be >= 1", file=sys.stderr)
        return 2

    if args.audit_limit < 1:
        print("error: --audit-limit must be >= 1", file=sys.stderr)
        return 2

    use_demo = args.demo or bool(args.fixture)
    fixture_path = args.fixture or DEFAULT_FIXTURE
    fixture_client = None

    if use_demo:
        try:
            fixture_client = FixtureClient(fixture_path)
        except (OSError, ValueError, KeyError) as e:
            print("error: cannot load fixture: %s" % e, file=sys.stderr)
            return 1
        client = fixture_client
        source = "fixture"
        now = _resolve_now(fixture_client)
    else:
        api_key = require_api_key()
        if api_key is None:
            return 2
        client = OneClaw(api_key)
        source = "live"
        now = None

    try:
        picture = collect_access(
            client,
            vault_filter=args.vault or "",
            audit_limit=args.audit_limit,
            now=now,
            source=source,
        )
        analysis = analyze_violations(
            picture,
            dormant_after_days=dormant_after,
            now=now,
        )
        report = build_report(picture, analysis)
    except OneClawError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    except Exception as e:
        print("error: review failed: %s" % e, file=sys.stderr)
        return 1

    planned, written = write_reports(report, args.out_dir, dry_run=args.dry_run)

    if args.json:
        sys.stdout.write(to_json(report))
    else:
        print(render_console(report))
        print("")
        if args.dry_run:
            print("Dry-run: would write %d file(s):" % len(planned))
            for item in planned:
                print("  - %s (%d bytes)" % (item["path"], item["bytes"]))
        elif written:
            print("Wrote:")
            for item in planned:
                print("  - %s" % item["path"])

    if args.fail_on_violations and report["totals"]["violations"]:
        return 1
    return 0
