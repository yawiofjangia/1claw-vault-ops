#!/usr/bin/env python3
"""CLI / report integration tests for access-review (offline, fixture + mocks)."""

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vault_ops import cmd_access_review as cli
from vault_ops.access_review.collect import collect_access, parse_timestamp
from vault_ops.access_review.fixtures import FixtureClient
from vault_ops.access_review.report import (
    build_report,
    render_console,
    render_markdown,
    write_reports,
)
from vault_ops.access_review.violations import analyze_violations
from vault_ops.client import OneClawError


def _fixture_report():
    client = FixtureClient()
    now = parse_timestamp(client.data["fixed_now"])
    picture = collect_access(client, now=now, source="fixture")
    analysis = analyze_violations(picture, dormant_after_days=90, now=now)
    return build_report(picture, analysis)


class ReportRenderTests(unittest.TestCase):
    def test_console_and_markdown_mark_fixtures(self):
        report = _fixture_report()
        console = render_console(report)
        self.assertIn("[FIXTURE DATA]", console)
        self.assertIn("Who can reach what", console)
        self.assertIn("Sign-off checklist", console)
        self.assertIn("ci-staging-bot", console)
        self.assertIn("prod_by_nonprod", console)

        md = render_markdown(report)
        self.assertIn("FIXTURE DATA", md)
        self.assertIn("Access matrix", md)
        self.assertIn("Sign-off checklist", md)
        self.assertIn("analytics-reader", md)


class WriteReportsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_write_and_dry_run(self):
        report = _fixture_report()
        planned, written = write_reports(report, self.tmp, dry_run=True)
        self.assertFalse(written)
        self.assertEqual(len(planned), 3)
        self.assertFalse(os.path.exists(planned[0]["path"]))

        planned2, written2 = write_reports(report, self.tmp, dry_run=False)
        self.assertTrue(written2)
        for item in planned2:
            self.assertTrue(os.path.isfile(item["path"]))
        with open(os.path.join(self.tmp, "signoff-checklist.json")) as f:
            data = json.load(f)
        self.assertIn("checklist", data)
        self.assertGreater(len(data["checklist"]), 0)


class MainTests(unittest.TestCase):
    def test_demo_dry_run(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", stderr):
            code = cli.main(["--demo", "--dry-run"])
        self.assertEqual(code, 0)
        out = stdout.getvalue()
        self.assertIn("[FIXTURE DATA]", out)
        self.assertIn("Dry-run: would write", out)
        self.assertIn("access-review.md", out)

    def test_demo_fail_on_violations(self):
        stdout = io.StringIO()
        with mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", io.StringIO()):
            code = cli.main(["--demo", "--dry-run", "--fail-on-violations"])
        self.assertEqual(code, 1)

    def test_demo_json(self):
        stdout = io.StringIO()
        with mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", io.StringIO()):
            code = cli.main(["--demo", "--dry-run", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(stdout.getvalue())
        self.assertEqual(data["source"], "fixture")
        self.assertIn("violations", data)
        self.assertIn("signoff_checklist", data)
        self.assertGreater(data["totals"]["violations"], 0)

    def test_missing_api_key(self):
        env = {k: v for k, v in os.environ.items() if k != "ONECLAW_API_KEY"}
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch("sys.stdout", stdout), \
             mock.patch("sys.stderr", stderr):
            code = cli.main([])
        self.assertEqual(code, 2)
        self.assertIn("ONECLAW_API_KEY", stderr.getvalue())

    def test_api_error(self):
        class Boom:
            def vaults(self):
                raise OneClawError("boom")

        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.dict(os.environ, {"ONECLAW_API_KEY": "test-key"}), \
             mock.patch("vault_ops.cmd_access_review.OneClaw",
                        side_effect=lambda _k: Boom()), \
             mock.patch("sys.stdout", stdout), \
             mock.patch("sys.stderr", stderr):
            code = cli.main(["--dry-run"])
        self.assertEqual(code, 1)
        self.assertIn("error: boom", stderr.getvalue())

    def test_dormant_from_env(self):
        stdout = io.StringIO()
        with mock.patch.dict(os.environ, {"DORMANT_AFTER_DAYS": "30"}), \
             mock.patch("sys.stdout", stdout), \
             mock.patch("sys.stderr", io.StringIO()):
            code = cli.main(["--demo", "--dry-run", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(stdout.getvalue())
        self.assertEqual(data["dormant_after_days"], 30)

    def test_bad_dormant_arg(self):
        stderr = io.StringIO()
        with mock.patch("sys.stdout", io.StringIO()), \
             mock.patch("sys.stderr", stderr):
            code = cli.main(["--demo", "--dormant-after-days", "0"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
