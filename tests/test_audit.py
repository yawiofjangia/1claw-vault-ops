#!/usr/bin/env python3
"""Offline unit tests for vault_ops audit collect/render."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from test_vault_ops import FakeOneClaw
from vault_ops import cmd_audit


class AuditCollectRenderTests(unittest.TestCase):
    def test_total_secrets_across_two_vaults(self):
        fake = FakeOneClaw(
            "test-key",
            vaults=[
                {"id": "vault-1", "name": "default", "description": "a"},
                {"id": "vault-2", "name": "prod", "description": "b"},
            ],
            secrets_by_vault={
                "vault-1": [
                    {"path": "a/one", "type": "generic", "version": 1,
                     "created_at": "2026-01-01T00:00:00Z"},
                    {"path": "a/two", "type": "generic", "version": 1,
                     "created_at": "2026-01-02T00:00:00Z"},
                ],
                "vault-2": [
                    {"path": "b/one", "type": "generic", "version": 1,
                     "created_at": "2026-01-03T00:00:00Z"},
                ],
            },
            usage={
                "billing_tier": "free",
                "free_tier_limit": 1000,
                "current_month": {"total_requests": 42},
            },
        )
        report = cmd_audit.collect(fake, "", 10)
        self.assertEqual(report["total_secrets"], 3)
        self.assertEqual(len(report["vaults"]), 2)
        self.assertEqual(report["usage"]["tier"], "free")
        self.assertEqual(report["usage"]["requests_this_month"], 42)

    def test_vault_filter(self):
        fake = FakeOneClaw(
            "test-key",
            vaults=[
                {"id": "vault-1", "name": "default"},
                {"id": "vault-2", "name": "prod"},
            ],
            secrets_by_vault={
                "vault-1": [
                    {"path": "a/one", "type": "generic", "version": 1,
                     "created_at": "2026-01-01T00:00:00Z"},
                ],
                "vault-2": [
                    {"path": "b/one", "type": "generic", "version": 1,
                     "created_at": "2026-01-03T00:00:00Z"},
                    {"path": "b/two", "type": "generic", "version": 2,
                     "created_at": "2026-01-04T00:00:00Z"},
                ],
            },
        )
        report = cmd_audit.collect(fake, "prod", 10)
        self.assertEqual(len(report["vaults"]), 1)
        self.assertEqual(report["vaults"][0]["name"], "prod")
        self.assertEqual(report["total_secrets"], 2)

    def test_billing_usage_error_tolerated(self):
        fake = FakeOneClaw("test-key", usage=None)
        # FakeOneClaw.billing_usage raises OneClawError when usage is None.
        report = cmd_audit.collect(fake, "", 10)
        self.assertIsNone(report["usage"])
        self.assertEqual(report["total_secrets"], 3)

    def test_render_blast_radius_no_secret_values(self):
        fake = FakeOneClaw(
            "test-key",
            secret_values={
                ("vault-1", "examples/hello"): "hello-from-vault-SECRET",
                ("vault-1", "db/password"): "db-secret-VALUE",
                ("vault-1", "api-keys/openai"): "sk-not-real-VALUE",
            },
            usage={
                "billing_tier": "free",
                "free_tier_limit": 1000,
                "current_month": {"total_requests": 1},
            },
        )
        report = cmd_audit.collect(fake, "", 10)
        text = cmd_audit.render(report)
        self.assertIn("Blast radius:", text)
        self.assertIn("secret(s) across", text)
        self.assertNotIn("hello-from-vault-SECRET", text)
        self.assertNotIn("db-secret-VALUE", text)
        self.assertNotIn("sk-not-real-VALUE", text)
        # Ensure get_secret was never invoked.
        self.assertEqual(fake._reads, [])


if __name__ == "__main__":
    sys.exit(0 if unittest.main(verbosity=2, exit=False).result.wasSuccessful()
             else 1)
