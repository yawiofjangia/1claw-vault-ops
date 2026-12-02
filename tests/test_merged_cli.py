#!/usr/bin/env python3
"""Thin integration test: both merged subcommands run via vault_ops CLI."""

import io
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vault_ops import __main__ as vault_cli


class MergedSubcommandTests(unittest.TestCase):
    def test_help_lists_merged_commands(self):
        stdout = io.StringIO()
        with mock.patch("sys.stdout", stdout):
            code = vault_cli.main(["--help"])
        self.assertEqual(code, 0)
        out = stdout.getvalue()
        self.assertIn("secret-watchdog", out)
        self.assertIn("access-review", out)
        self.assertIn("rotate-check", out)

    def test_secret_watchdog_via_dispatcher(self):
        stdout = io.StringIO()
        with mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", io.StringIO()):
            code = vault_cli.main([
                "secret-watchdog", "--demo", "--dry-run", "--json",
            ])
        self.assertEqual(code, 0)
        data = json.loads(stdout.getvalue())
        self.assertEqual(data["source"], "fixture")
        self.assertEqual(data["total_secrets"], 7)
        self.assertEqual(data["flagged_count"], 4)
        self.assertEqual(data["rotation_queue"][0]["path"], "prod/stripe-secret")
        self.assertEqual(data["rotation_queue"][0]["priority"], "CRITICAL")
        self.assertEqual(data["rotation_queue"][0]["priority_score"], 105)

    def test_access_review_via_dispatcher(self):
        stdout = io.StringIO()
        with mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", io.StringIO()):
            code = vault_cli.main([
                "access-review", "--demo", "--dry-run", "--json",
            ])
        self.assertEqual(code, 0)
        data = json.loads(stdout.getvalue())
        self.assertEqual(data["source"], "fixture")
        self.assertEqual(data["totals"]["grants"], 7)
        self.assertEqual(data["totals"]["violations"], 7)
        self.assertEqual(data["severity_counts"]["CRITICAL"], 4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
