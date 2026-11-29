#!/usr/bin/env python3
"""Offline unit tests for vault_ops rotate-check."""

import datetime
import io
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from test_vault_ops import FakeOneClaw
from vault_ops import cmd_rotate
from vault_ops.client import OneClawError


FIXED_NOW = datetime.datetime(2026, 4, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)


class CollectTests(unittest.TestCase):
    def test_stale_secret_flagged(self):
        fake = FakeOneClaw("test-key", secrets_by_vault={
            "vault-1": [
                {"path": "old/secret", "type": "generic", "version": 3,
                 "created_at": "2025-01-01T00:00:00Z"},
            ],
        })
        report = cmd_rotate.collect(fake, "", 90, now=FIXED_NOW)
        self.assertEqual(report["total_secrets"], 1)
        self.assertEqual(report["stale_count"], 1)
        self.assertEqual(report["never_rotated_count"], 0)
        flagged = report["vaults"][0]["flagged"]
        self.assertEqual(len(flagged), 1)
        self.assertTrue(flagged[0]["stale"])
        self.assertFalse(flagged[0]["never_rotated"])
        self.assertGreater(flagged[0]["age_days"], 90)

    def test_fresh_secrets_empty_flagged(self):
        fake = FakeOneClaw("test-key", secrets_by_vault={
            "vault-1": [
                {"path": "fresh/secret", "type": "generic", "version": 2,
                 "created_at": "2026-03-15T00:00:00Z"},
            ],
        })
        report = cmd_rotate.collect(fake, "", 90, now=FIXED_NOW)
        self.assertEqual(report["total_secrets"], 1)
        self.assertEqual(report["stale_count"], 0)
        self.assertEqual(report["never_rotated_count"], 0)
        self.assertEqual(report["vaults"][0]["flagged"], [])

    def test_both_flags_and_stale_only(self):
        fake = FakeOneClaw("test-key", secrets_by_vault={
            "vault-1": [
                {"path": "never/rotated", "type": "generic", "version": 1,
                 "created_at": "2025-01-01T00:00:00Z"},
                {"path": "old/rotated", "type": "generic", "version": 5,
                 "created_at": "2025-01-01T00:00:00Z"},
            ],
        })
        report = cmd_rotate.collect(fake, "", 90, now=FIXED_NOW)
        by_path = {s["path"]: s for s in report["vaults"][0]["flagged"]}
        self.assertTrue(by_path["never/rotated"]["stale"])
        self.assertTrue(by_path["never/rotated"]["never_rotated"])
        self.assertTrue(by_path["old/rotated"]["stale"])
        self.assertFalse(by_path["old/rotated"]["never_rotated"])
        self.assertEqual(report["stale_count"], 2)
        self.assertEqual(report["never_rotated_count"], 1)

    def test_vault_filter(self):
        fake = FakeOneClaw(
            "test-key",
            vaults=[
                {"id": "vault-1", "name": "default"},
                {"id": "vault-2", "name": "prod"},
            ],
            secrets_by_vault={
                "vault-1": [
                    {"path": "default/old", "type": "generic", "version": 1,
                     "created_at": "2025-01-01T00:00:00Z"},
                ],
                "vault-2": [
                    {"path": "prod/old", "type": "generic", "version": 1,
                     "created_at": "2025-01-01T00:00:00Z"},
                ],
            },
        )
        report = cmd_rotate.collect(fake, "prod", 90, now=FIXED_NOW)
        self.assertEqual(len(report["vaults"]), 1)
        self.assertEqual(report["vaults"][0]["name"], "prod")
        self.assertEqual(report["total_secrets"], 1)
        self.assertEqual(report["vaults"][0]["flagged"][0]["path"], "prod/old")

    def test_missing_created_at_never_stale(self):
        fake = FakeOneClaw("test-key", secrets_by_vault={
            "vault-1": [
                {"path": "no/date", "type": "generic", "version": 1},
                {"path": "bad/date", "type": "generic", "version": 3,
                 "created_at": "not-a-timestamp"},
                {"path": "ok/fresh", "type": "generic", "version": 2,
                 "created_at": "2026-03-01T00:00:00Z"},
            ],
        })
        report = cmd_rotate.collect(fake, "", 90, now=FIXED_NOW)
        self.assertEqual(report["stale_count"], 0)
        flagged = {s["path"]: s for s in report["vaults"][0]["flagged"]}
        self.assertIn("no/date", flagged)
        self.assertIsNone(flagged["no/date"]["age_days"])
        self.assertFalse(flagged["no/date"]["stale"])
        self.assertTrue(flagged["no/date"]["never_rotated"])
        # version>=2 + unparseable date: not stale, not never-rotated → unflagged
        self.assertNotIn("bad/date", flagged)
        self.assertNotIn("ok/fresh", flagged)
        text = cmd_rotate.render(report)
        self.assertIn("age=unknown", text)
        self.assertNotIn("sk-", text)


class MainTests(unittest.TestCase):
    def _run(self, argv, fake=None, api_key="test-api-key",
             collect_now=FIXED_NOW):
        fake = fake or FakeOneClaw(api_key, secrets_by_vault={
            "vault-1": [
                {"path": "old/secret", "type": "generic", "version": 2,
                 "created_at": "2025-01-01T00:00:00Z"},
            ],
        })
        stdout = io.StringIO()
        stderr = io.StringIO()
        real_collect = cmd_rotate.collect

        def pinned_collect(client, vault_filter, max_age_days, now=None):
            return real_collect(client, vault_filter, max_age_days,
                                now=collect_now)

        with mock.patch.dict(os.environ, {"ONECLAW_API_KEY": api_key},
                             clear=False), \
             mock.patch("vault_ops.cmd_rotate.OneClaw",
                        side_effect=lambda _k: fake), \
             mock.patch("vault_ops.cmd_rotate.collect",
                        side_effect=pinned_collect), \
             mock.patch("sys.stdout", stdout), \
             mock.patch("sys.stderr", stderr):
            code = cmd_rotate.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_stale_exits_1(self):
        code, out, _err = self._run(["--max-age-days", "90"])
        self.assertEqual(code, 1)
        self.assertIn("1Claw rotation check", out)
        self.assertIn("[STALE]", out)
        self.assertIn("Rotation check:", out)

    def test_fresh_exits_0(self):
        fake = FakeOneClaw("test-key", secrets_by_vault={
            "vault-1": [
                {"path": "fresh/secret", "type": "generic", "version": 2,
                 "created_at": "2026-03-15T00:00:00Z"},
            ],
        })
        code, out, _err = self._run(["--max-age-days", "90"], fake=fake)
        self.assertEqual(code, 0)
        self.assertIn("(all secrets within rotation policy)", out)
        self.assertIn("0 stale", out)

    def test_json_shape(self):
        code, out, _err = self._run(["--json", "--max-age-days", "90"])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertIn("generated_at", data)
        self.assertEqual(data["max_age_days"], 90)
        self.assertEqual(data["total_secrets"], 1)
        self.assertEqual(data["stale_count"], 1)
        self.assertEqual(data["never_rotated_count"], 0)
        self.assertEqual(len(data["vaults"]), 1)
        flagged = data["vaults"][0]["flagged"]
        self.assertEqual(len(flagged), 1)
        item = flagged[0]
        for key in ("path", "version", "created_at", "age_days",
                    "stale", "never_rotated"):
            self.assertIn(key, item)
        self.assertTrue(item["stale"])
        self.assertFalse(item["never_rotated"])

    def test_vault_filter_main(self):
        fake = FakeOneClaw(
            "test-key",
            vaults=[
                {"id": "vault-1", "name": "default"},
                {"id": "vault-2", "name": "prod"},
            ],
            secrets_by_vault={
                "vault-1": [
                    {"path": "default/old", "type": "generic", "version": 2,
                     "created_at": "2025-01-01T00:00:00Z"},
                ],
                "vault-2": [
                    {"path": "prod/fresh", "type": "generic", "version": 2,
                     "created_at": "2026-03-15T00:00:00Z"},
                ],
            },
        )
        code, out, _err = self._run(
            ["--vault", "prod", "--json"], fake=fake)
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(len(data["vaults"]), 1)
        self.assertEqual(data["vaults"][0]["name"], "prod")
        self.assertEqual(data["vaults"][0]["flagged"], [])
        self.assertEqual(data["stale_count"], 0)

    def test_missing_api_key(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        env = {k: v for k, v in os.environ.items() if k != "ONECLAW_API_KEY"}
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch("sys.stdout", stdout), \
             mock.patch("sys.stderr", stderr):
            code = cmd_rotate.main([])
        self.assertEqual(code, 2)
        self.assertIn("ONECLAW_API_KEY", stderr.getvalue())

    def test_api_error_exits_1(self):
        class BoomClient(FakeOneClaw):
            def vaults(self):
                raise OneClawError("boom")

        fake = BoomClient("test-key")
        code, _out, err = self._run([], fake=fake)
        self.assertEqual(code, 1)
        self.assertIn("error: boom", err)


if __name__ == "__main__":
    sys.exit(0 if unittest.main(verbosity=2, exit=False).result.wasSuccessful()
             else 1)
