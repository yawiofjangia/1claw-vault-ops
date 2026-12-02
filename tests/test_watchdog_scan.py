#!/usr/bin/env python3
"""Unit tests for vault secret scanning / age logic."""

import datetime
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vault_ops.secret_watchdog.fixtures import FixtureClient
from vault_ops.secret_watchdog.scan import (
    effective_reference,
    normalize_secret,
    scan_vaults,
    should_flag,
)


FIXED_NOW = datetime.datetime(2026, 12, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)


class FakeClient:
    def __init__(self, vaults, secrets_by_vault):
        self._vaults = vaults
        self._secrets = secrets_by_vault

    def vaults(self):
        return list(self._vaults)

    def list_secrets(self, vault_id):
        return list(self._secrets.get(vault_id) or [])


class ReferenceTests(unittest.TestCase):
    def test_prefers_updated_at(self):
        value, field = effective_reference({
            "created_at": "2024-01-01T00:00:00Z",
            "updated_at": "2026-11-01T00:00:00Z",
        })
        self.assertEqual(field, "updated_at")
        self.assertTrue(value.startswith("2026-11"))

    def test_falls_back_to_created_at(self):
        value, field = effective_reference({"created_at": "2024-01-01T00:00:00Z"})
        self.assertEqual(field, "created_at")
        self.assertTrue(value.startswith("2024"))

    def test_missing(self):
        value, field = effective_reference({})
        self.assertIsNone(value)
        self.assertIsNone(field)


class NormalizeTests(unittest.TestCase):
    def test_updated_at_keeps_old_created_young(self):
        """Key distinction vs created_at-only stale checks."""
        secret = {
            "path": "examples/hello",
            "version": 2,
            "created_at": "2025-01-01T00:00:00Z",
            "updated_at": "2026-11-20T00:00:00Z",
        }
        vault = {"id": "v1", "name": "default"}
        record = normalize_secret(secret, vault, FIXED_NOW, rotate_after_days=90)
        self.assertEqual(record["age_reference"], "updated_at")
        self.assertEqual(record["age_days"], 11)
        self.assertFalse(record["past_threshold"])
        self.assertFalse(should_flag(record))  # version>=2, young, no expiry

    def test_expired_flagged(self):
        secret = {
            "path": "prod/key",
            "version": 2,
            "created_at": "2026-11-01T00:00:00Z",
            "updated_at": "2026-11-01T00:00:00Z",
            "expires_at": "2026-11-15T00:00:00Z",
        }
        record = normalize_secret(
            secret, {"id": "v", "name": "prod"}, FIXED_NOW, 90)
        self.assertTrue(record["expired"])
        self.assertTrue(should_flag(record))


class ScanTests(unittest.TestCase):
    def test_scan_fixture_snapshot(self):
        client = FixtureClient()
        report = scan_vaults(
            client, rotate_after_days=90, now=FIXED_NOW, source="fixture")
        self.assertEqual(report["source"], "fixture")
        self.assertEqual(report["total_secrets"], 7)
        self.assertGreater(report["flagged_count"], 0)
        queue = report["rotation_queue"]
        # Highest priority should be the expired prod stripe secret.
        self.assertEqual(queue[0]["path"], "prod/stripe-secret")
        self.assertEqual(queue[0]["priority"], "CRITICAL")
        # examples/hello was rotated recently via updated_at — not in queue
        # solely for age (version 2, age 11d). Confirm it is not past_threshold.
        by_path = {s["path"]: s for s in report["all_secrets"]}
        self.assertFalse(by_path["examples/hello"]["past_threshold"])
        self.assertEqual(by_path["examples/hello"]["age_reference"], "updated_at")

    def test_vault_filter(self):
        client = FixtureClient()
        report = scan_vaults(
            client, vault_filter="prod", rotate_after_days=90,
            now=FIXED_NOW, source="fixture")
        self.assertEqual(len(report["vaults_scanned"]), 1)
        self.assertEqual(report["vaults_scanned"][0]["name"], "prod")
        for item in report["rotation_queue"]:
            self.assertEqual(item["vault_name"], "prod")

    def test_empty_vault(self):
        client = FakeClient(
            [{"id": "empty", "name": "empty"}],
            {"empty": []},
        )
        report = scan_vaults(
            client, rotate_after_days=90, now=FIXED_NOW, source="live")
        self.assertEqual(report["total_secrets"], 0)
        self.assertEqual(report["flagged_count"], 0)
        self.assertEqual(report["rotation_queue"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
