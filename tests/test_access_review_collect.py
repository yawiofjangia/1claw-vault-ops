#!/usr/bin/env python3
"""Collector / fixture tests (offline)."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vault_ops.access_review.collect import collect_access, parse_timestamp
from vault_ops.access_review.fixtures import FixtureClient
from vault_ops.client import OneClawError


class FixtureClientTests(unittest.TestCase):
    def test_requires_fixture_label(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write('{"vaults": []}')
            path = f.name
        try:
            with self.assertRaises(ValueError) as ctx:
                FixtureClient(path)
            self.assertIn("FIXTURE", str(ctx.exception))
        finally:
            os.unlink(path)

    def test_loads_default_snapshot(self):
        client = FixtureClient()
        self.assertEqual(client.data["label"], "FIXTURE")
        self.assertGreaterEqual(len(client.vaults()), 2)
        self.assertGreaterEqual(len(client.principals()), 4)
        self.assertGreaterEqual(len(client.all_grants()), 5)


class CollectTests(unittest.TestCase):
    def test_fixture_picture_shape(self):
        client = FixtureClient()
        now = parse_timestamp(client.data["fixed_now"])
        picture = collect_access(client, now=now, source="fixture")
        self.assertEqual(picture["source"], "fixture")
        self.assertEqual(picture["generated_at"], "2026-12-01T12:00:00Z")
        self.assertGreaterEqual(picture["total_secrets"], 5)
        self.assertGreaterEqual(picture["total_grants"], 5)
        self.assertGreaterEqual(len(picture["access_matrix"]), 5)
        names = {p["name"] for p in picture["principals"]}
        self.assertIn("ci-staging-bot", names)
        self.assertIn("analytics-reader", names)

    def test_vault_filter(self):
        client = FixtureClient()
        now = parse_timestamp(client.data["fixed_now"])
        picture = collect_access(
            client, vault_filter="staging", now=now, source="fixture",
        )
        self.assertEqual(len(picture["vaults"]), 1)
        self.assertEqual(picture["vaults"][0]["name"], "staging")
        for grant in picture["grants"]:
            self.assertEqual(grant["vault_name"], "staging")

    def test_audit_synthesis_when_no_grants_endpoint(self):
        """Live-shaped client without grants still yields matrix from audit."""

        class AuditOnlyClient:
            def vaults(self):
                return [{"id": "v1", "name": "prod", "environment": "production"}]

            def list_secrets(self, vault_id):
                return [{"path": "prod/stripe-secret", "type": "generic", "version": 1}]

            def list_agents(self):
                raise OneClawError("GET /v1/agents -> HTTP 404")

            def list_api_keys(self):
                raise OneClawError("GET /v1/api-keys -> HTTP 404")

            def list_grants(self, vault_id):
                raise OneClawError("GET /v1/vaults/v1/grants -> HTTP 404")

            def audit_events(self, limit=100):
                return [{
                    "action": "secret.read",
                    "actor_id": "agent-x",
                    "actor_type": "agent",
                    "actor_name": "staging-runner",
                    "vault_id": "v1",
                    "path": "prod/stripe-secret",
                    "timestamp": "2026-11-01T00:00:00Z",
                }]

        picture = collect_access(
            AuditOnlyClient(),
            now=parse_timestamp("2026-12-01T12:00:00Z"),
            source="live",
        )
        self.assertEqual(picture["total_grants"], 1)
        self.assertEqual(picture["grants"][0]["principal_id"], "agent-x")
        self.assertTrue(
            any("synthesised" in n for n in picture["collector_notes"])
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
