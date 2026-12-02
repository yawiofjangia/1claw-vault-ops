#!/usr/bin/env python3
"""CLI / report integration tests for secret-watchdog (offline, fixture + mocks)."""

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vault_ops import cmd_secret_watchdog as cli
from vault_ops.client import OneClawError
from vault_ops.secret_watchdog.fixtures import FixtureClient
from vault_ops.secret_watchdog.report import render_console, render_markdown, write_reports
from vault_ops.secret_watchdog.scan import parse_timestamp, scan_vaults


class ReportRenderTests(unittest.TestCase):
    def test_console_and_markdown_mark_fixtures(self):
        client = FixtureClient()
        report = scan_vaults(
            client, rotate_after_days=90,
            now=parse_timestamp(client.data["fixed_now"]),
            source="fixture",
        )
        console = render_console(report)
        self.assertIn("[FIXTURE DATA]", console)
        self.assertIn("Prioritized rotation queue", console)
        self.assertIn("prod/stripe-secret", console)

        md = render_markdown(report)
        self.assertIn("FIXTURE DATA", md)
        self.assertIn("Prioritized rotation queue", md)
        self.assertIn("prod/stripe-secret", md)


class WriteReportsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _report(self):
        client = FixtureClient()
        return scan_vaults(
            client, rotate_after_days=90,
            now=parse_timestamp(client.data["fixed_now"]),
            source="fixture",
        )

    def test_write_and_dry_run(self):
        report = self._report()
        planned, written = write_reports(report, self.tmp, dry_run=True)
        self.assertFalse(written)
        self.assertEqual(len(planned), 3)
        self.assertFalse(os.path.exists(planned[0]["path"]))

        planned2, written2 = write_reports(report, self.tmp, dry_run=False)
        self.assertTrue(written2)
        for item in planned2:
            self.assertTrue(os.path.isfile(item["path"]))
        with open(os.path.join(self.tmp, "rotation-queue.json")) as f:
            data = json.load(f)
        self.assertIn("queue", data)
        self.assertGreater(len(data["queue"]), 0)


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
        self.assertIn("rotation-report.md", out)

    def test_demo_fail_on_flagged(self):
        stdout = io.StringIO()
        with mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", io.StringIO()):
            code = cli.main(["--demo", "--dry-run", "--fail-on-flagged"])
        self.assertEqual(code, 1)

    def test_demo_json(self):
        stdout = io.StringIO()
        with mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", io.StringIO()):
            code = cli.main(["--demo", "--dry-run", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(stdout.getvalue())
        self.assertEqual(data["source"], "fixture")
        self.assertIn("rotation_queue", data)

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
             mock.patch("vault_ops.cmd_secret_watchdog.OneClaw",
                        side_effect=lambda _k: Boom()), \
             mock.patch("sys.stdout", stdout), \
             mock.patch("sys.stderr", stderr):
            code = cli.main(["--dry-run"])
        self.assertEqual(code, 1)
        self.assertIn("error: boom", stderr.getvalue())

    def test_rotate_after_from_env(self):
        stdout = io.StringIO()
        with mock.patch.dict(os.environ, {"ROTATE_AFTER_DAYS": "30"}), \
             mock.patch("sys.stdout", stdout), \
             mock.patch("sys.stderr", io.StringIO()):
            code = cli.main(["--demo", "--dry-run", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(stdout.getvalue())
        self.assertEqual(data["rotate_after_days"], 30)


if __name__ == "__main__":
    unittest.main(verbosity=2)
