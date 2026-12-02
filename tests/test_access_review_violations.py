#!/usr/bin/env python3
"""Unit tests for least-privilege violation detection."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vault_ops.access_review.collect import collect_access, parse_timestamp
from vault_ops.access_review.fixtures import FixtureClient
from vault_ops.access_review.violations import (
    analyze_violations,
    dormant_info,
    is_over_broad,
    prod_cross_env,
)


def _now():
    return parse_timestamp("2026-12-01T12:00:00Z")


class HeuristicTests(unittest.TestCase):
    def test_over_broad_vault_and_star(self):
        self.assertTrue(is_over_broad({"scope": "vault", "paths": ["*"]}))
        self.assertTrue(is_over_broad({"scope": "path", "paths": ["*"]}))
        self.assertFalse(
            is_over_broad({"scope": "path", "paths": ["prod/stripe-secret"]})
        )

    def test_dormant_never_and_aged(self):
        now = _now()
        dormant, age, reason = dormant_info(
            {"last_used_at": None}, now, 90
        )
        self.assertTrue(dormant)
        self.assertIsNone(age)
        self.assertIn("never", reason)

        dormant2, age2, _ = dormant_info(
            {"last_used_at": "2026-04-10T00:00:00Z"}, now, 90
        )
        self.assertTrue(dormant2)
        self.assertGreaterEqual(age2, 90)

        dormant3, age3, reason3 = dormant_info(
            {"last_used_at": "2026-11-28T00:00:00Z"}, now, 90
        )
        self.assertFalse(dormant3)
        self.assertIsNone(reason3)
        self.assertLess(age3, 90)

    def test_prod_cross_env(self):
        cross, hits = prod_cross_env({
            "principal_environment": "staging",
            "vault_environment": "production",
            "paths": ["prod/aws-access"],
        })
        self.assertTrue(cross)
        self.assertTrue(hits)

        cross2, _ = prod_cross_env({
            "principal_environment": "production",
            "vault_environment": "production",
            "paths": ["prod/stripe-secret"],
        })
        self.assertFalse(cross2)


class FixtureViolationTests(unittest.TestCase):
    def setUp(self):
        self.client = FixtureClient()
        self.now = parse_timestamp(self.client.data["fixed_now"])
        self.picture = collect_access(
            self.client, now=self.now, source="fixture",
        )
        self.analysis = analyze_violations(
            self.picture, dormant_after_days=90, now=self.now,
        )

    def test_finds_expected_kinds(self):
        kinds = {v["kind"] for v in self.analysis["violations"]}
        self.assertIn("over_broad", kinds)
        self.assertIn("dormant", kinds)
        self.assertIn("prod_by_nonprod", kinds)
        self.assertGreaterEqual(self.analysis["violation_count"], 4)

    def test_staging_agent_prod_leak_is_critical(self):
        hits = [
            v for v in self.analysis["violations"]
            if v["kind"] == "prod_by_nonprod"
            and v.get("principal_name") == "ci-staging-bot"
        ]
        self.assertTrue(hits)
        self.assertEqual(hits[0]["severity"], "CRITICAL")
        self.assertIn("prod/aws-access", hits[0]["paths"])

    def test_analytics_dev_key_triple_flagged(self):
        """Dev key with vault-wide prod read: over_broad + dormant + cross-env."""
        related = [
            v for v in self.analysis["violations"]
            if v.get("principal_name") == "analytics-reader"
        ]
        kinds = {v["kind"] for v in related}
        self.assertIn("over_broad", kinds)
        self.assertIn("dormant", kinds)
        self.assertIn("prod_by_nonprod", kinds)

    def test_owner_vault_wide_is_low(self):
        owner_flags = [
            v for v in self.analysis["violations"]
            if v.get("principal_name") == "vault-owner"
            and v["kind"] == "over_broad"
        ]
        self.assertEqual(len(owner_flags), 1)
        self.assertEqual(owner_flags[0]["severity"], "LOW")

    def test_checklist_matches_violations(self):
        self.assertEqual(
            len(self.analysis["signoff_checklist"]),
            self.analysis["violation_count"],
        )
        for item in self.analysis["signoff_checklist"]:
            self.assertFalse(item["signed_off"])
            self.assertTrue(item["id"].startswith("check-"))

    def test_legacy_never_used_is_critical_dormant(self):
        hits = [
            v for v in self.analysis["violations"]
            if v["kind"] == "dormant"
            and v.get("principal_name") == "legacy-ops-key"
        ]
        self.assertTrue(hits)
        self.assertEqual(hits[0]["severity"], "CRITICAL")


if __name__ == "__main__":
    unittest.main(verbosity=2)
