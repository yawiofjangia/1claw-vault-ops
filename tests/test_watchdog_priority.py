#!/usr/bin/env python3
"""Unit tests for risk priority scoring."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vault_ops.secret_watchdog.priority import (
    band_for_score,
    path_is_sensitive,
    prioritize,
    recommend_action,
    score_secret,
)


class BandTests(unittest.TestCase):
    def test_bands(self):
        self.assertEqual(band_for_score(90), "CRITICAL")
        self.assertEqual(band_for_score(80), "CRITICAL")
        self.assertEqual(band_for_score(55), "HIGH")
        self.assertEqual(band_for_score(30), "MEDIUM")
        self.assertEqual(band_for_score(0), "LOW")


class PathTests(unittest.TestCase):
    def test_sensitive_paths(self):
        self.assertTrue(path_is_sensitive("prod/stripe-secret"))
        self.assertTrue(path_is_sensitive("api-keys/openai"))
        self.assertTrue(path_is_sensitive("db/password"))
        self.assertFalse(path_is_sensitive("internal/readme-note"))
        self.assertFalse(path_is_sensitive("examples/hello"))


class ScoreTests(unittest.TestCase):
    def test_expired_criticalish(self):
        item = {
            "path": "prod/stripe-secret",
            "age_days": 120,
            "past_threshold": True,
            "expired": True,
            "never_rotated": False,
            "expires_in_days": -10,
        }
        score, reasons = score_secret(item, 90)
        self.assertGreaterEqual(score, 80)
        self.assertIn("past explicit expiry", reasons)
        self.assertEqual(band_for_score(score), "CRITICAL")

    def test_fresh_never_rotated_low_or_medium(self):
        item = {
            "path": "misc/note",
            "age_days": 10,
            "past_threshold": False,
            "expired": False,
            "never_rotated": True,
        }
        score, reasons = score_secret(item, 90)
        self.assertIn("never rotated (version <= 1)", reasons)
        self.assertLess(score, 55)

    def test_age_multiples(self):
        base = {
            "path": "x",
            "past_threshold": True,
            "expired": False,
            "never_rotated": False,
        }
        s3, r3 = score_secret(dict(base, age_days=300), 90)
        s2, r2 = score_secret(dict(base, age_days=200), 90)
        s1, r1 = score_secret(dict(base, age_days=100), 90)
        self.assertGreater(s3, s2)
        self.assertGreater(s2, s1)
        self.assertTrue(any("3x" in r for r in r3))
        self.assertTrue(any("2x" in r for r in r2))


class PrioritizeTests(unittest.TestCase):
    def test_queue_sorted_and_actions(self):
        flagged = [
            {
                "path": "misc/old",
                "age_days": 100,
                "past_threshold": True,
                "expired": False,
                "never_rotated": False,
            },
            {
                "path": "prod/stripe-secret",
                "age_days": 400,
                "past_threshold": True,
                "expired": True,
                "never_rotated": False,
                "expires_in_days": -5,
            },
        ]
        queue = prioritize(flagged, 90)
        self.assertEqual(len(queue), 2)
        self.assertEqual(queue[0]["path"], "prod/stripe-secret")
        self.assertEqual(queue[0]["priority"], "CRITICAL")
        self.assertIn("Rotate immediately", queue[0]["recommended_action"])
        self.assertIn("priority_score", queue[1])
        self.assertTrue(recommend_action(queue[1], queue[1]["priority"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
