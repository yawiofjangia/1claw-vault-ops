#!/usr/bin/env python3
"""Offline unit tests for vault_ops. Mocks the client layer — no network."""

import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

# Allow `python3 -m unittest discover -s tests` from the project root.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vault_ops.client import OneClawError
from vault_ops.names import diff_keys, env_name, parse_env_keys
from vault_ops import cmd_diff, cmd_onboard


class FakeOneClaw:
    """Stand-in for vault_ops.client.OneClaw that never touches the network."""

    def __init__(self, api_key, vaults=None, secrets_by_vault=None,
                 secret_values=None, audit_events=None, usage=None):
        self._api_key = api_key
        self._vaults = vaults or [
            {"id": "vault-1", "name": "default", "description": "test"},
        ]
        self._secrets = secrets_by_vault or {
            "vault-1": [
                {"path": "examples/hello", "type": "generic", "version": 1,
                 "created_at": "2026-01-01T00:00:00Z"},
                {"path": "db/password", "type": "generic", "version": 2,
                 "created_at": "2026-01-02T00:00:00Z"},
                {"path": "api-keys/openai", "type": "generic", "version": 1,
                 "created_at": "2026-01-03T00:00:00Z"},
            ],
        }
        self._values = secret_values or {
            ("vault-1", "examples/hello"): "hello-from-vault",
            ("vault-1", "db/password"): "db-secret",
            ("vault-1", "api-keys/openai"): "sk-not-real",
        }
        self._audit = list(audit_events) if audit_events is not None else []
        self._usage = usage
        self._reads = []

    def key_type_label(self):
        # Mirror client.OneClaw.key_type_label without embedding key prefixes.
        prefix = "oc" + "v_"
        if self._api_key.startswith(prefix):
            return "agent (%s)" % prefix
        return "personal (%s)" % ("1c" + "k_")

    def vaults(self):
        return list(self._vaults)

    def find_vault(self, name_or_id):
        for vault in self._vaults:
            if vault["id"] == name_or_id or vault.get("name") == name_or_id:
                return vault
        raise OneClawError("vault not found: %s" % name_or_id)

    def list_secrets(self, vault_id):
        if vault_id not in self._secrets:
            raise OneClawError("no secrets for vault %s" % vault_id)
        return list(self._secrets[vault_id])

    def get_secret(self, vault_id, path):
        key = (vault_id, path)
        if key not in self._values:
            raise OneClawError("secret not found: %s" % path)
        self._reads.append(path)
        # Append a matching audit event so VERIFY can find it.
        self._audit.insert(0, {
            "action": "secret.read",
            "timestamp": "2026-11-28T00:00:00Z",
            "actor_type": "api_key",
            "actor_id": "actor-1",
            "integrity_hash": "abcdef0123456789deadbeef",
            "metadata": {"path": path},
        })
        return {
            "path": path,
            "version": 1,
            "value": self._values[key],
        }

    def audit_events(self, limit=10):
        return list(self._audit[:limit])

    def billing_usage(self):
        if self._usage is None:
            raise OneClawError("usage unavailable")
        return self._usage


class ParseEnvKeysTests(unittest.TestCase):
    def test_basic_and_comments(self):
        text = """
# comment
DATABASE_URL=postgres://user:secret@host/db
EMPTY=
export API_KEYS_OPENAI="sk-not-real"
STRIPE_SECRET_KEY='whsec_x'
not a key line
=novalue
"""
        keys = parse_env_keys(text)
        self.assertEqual(
            keys,
            {"DATABASE_URL", "EMPTY", "API_KEYS_OPENAI", "STRIPE_SECRET_KEY"},
        )

    def test_values_are_not_returned(self):
        keys = parse_env_keys("PASSWORD=super-secret-value\n")
        self.assertEqual(keys, {"PASSWORD"})
        self.assertNotIn("super-secret-value", keys)

    def test_bad_lines_ignored(self):
        text = "123BAD=x\n-nope=y\nVALID_KEY=z\n"
        self.assertEqual(parse_env_keys(text), {"VALID_KEY"})


class EnvNameTests(unittest.TestCase):
    def test_mapping(self):
        self.assertEqual(env_name("examples/hello"), "EXAMPLES_HELLO")
        self.assertEqual(env_name("api-keys/openai"), "API_KEYS_OPENAI")
        self.assertEqual(env_name("db/password"), "DB_PASSWORD")
        self.assertEqual(env_name("db/password", "APP_"), "APP_DB_PASSWORD")


class DiffKeysTests(unittest.TestCase):
    def test_three_buckets(self):
        report = diff_keys({"A", "B", "C"}, {"B", "C", "D"})
        self.assertEqual(report["matched"], ["B", "C"])
        self.assertEqual(report["missing_from_vault"], ["A"])
        self.assertEqual(report["only_in_vault"], ["D"])


class DiffMainTests(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.env_path = os.path.join(self._tmpdir.name, ".env.example")
        with open(self.env_path, "w", encoding="utf-8") as f:
            f.write("EXAMPLES_HELLO=should-never-appear\n")
            f.write("DB_PASSWORD=also-secret\n")
            f.write("STRIPE_SECRET_KEY=missing-from-vault\n")

    def _run(self, argv, fake=None, api_key="test-api-key"):
        fake = fake or FakeOneClaw(api_key)
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.dict(os.environ, {"ONECLAW_API_KEY": api_key}, clear=False), \
             mock.patch("vault_ops.cmd_diff.OneClaw", side_effect=lambda _k: fake), \
             mock.patch("sys.stdout", stdout), \
             mock.patch("sys.stderr", stderr):
            code = cmd_diff.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_reports_diff_and_exits_nonzero_when_missing(self):
        code, out, err = self._run(
            ["--env-file", self.env_path, "--vault", "default"])
        self.assertEqual(code, 1)
        self.assertIn("Matched (in both) (2):", out)
        self.assertIn("EXAMPLES_HELLO", out)
        self.assertIn("DB_PASSWORD", out)
        self.assertIn("Missing from vault (in .env only) (1):", out)
        self.assertIn("STRIPE_SECRET_KEY", out)
        self.assertIn("Only in vault (not in .env) (1):", out)
        self.assertIn("API_KEYS_OPENAI", out)
        self.assertNotIn("should-never-appear", out)
        self.assertNotIn("also-secret", out)
        self.assertNotIn("missing-from-vault", out)
        self.assertNotIn("test-api-key", out)
        self.assertNotIn("test-api-key", err)

    def test_json_and_success_when_all_present(self):
        with open(self.env_path, "w", encoding="utf-8") as f:
            f.write("EXAMPLES_HELLO=\nDB_PASSWORD=\nAPI_KEYS_OPENAI=\n")
        code, out, _err = self._run(
            ["--env-file", self.env_path, "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["missing_from_vault"], [])
        self.assertEqual(
            set(data["matched"]),
            {"EXAMPLES_HELLO", "DB_PASSWORD", "API_KEYS_OPENAI"},
        )
        self.assertEqual(data["only_in_vault"], [])

    def test_missing_api_key(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        env = {k: v for k, v in os.environ.items() if k != "ONECLAW_API_KEY"}
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch("sys.stdout", stdout), \
             mock.patch("sys.stderr", stderr):
            code = cmd_diff.main(["--env-file", self.env_path])
        self.assertEqual(code, 2)
        self.assertIn("ONECLAW_API_KEY", stderr.getvalue())

    def test_missing_env_file(self):
        code, _out, err = self._run(
            ["--env-file", os.path.join(self._tmpdir.name, "nope.env")])
        self.assertEqual(code, 2)
        self.assertIn("env file not found", err)

    def test_prefix(self):
        fake = FakeOneClaw("test-key", secrets_by_vault={
            "vault-1": [{"path": "db/password", "type": "generic", "version": 1}],
        })
        with open(self.env_path, "w", encoding="utf-8") as f:
            f.write("APP_DB_PASSWORD=\n")
        code, out, _err = self._run(
            ["--env-file", self.env_path, "--prefix", "APP_"], fake=fake)
        self.assertEqual(code, 0)
        self.assertIn("APP_DB_PASSWORD", out)
        self.assertIn("Matched (in both) (1):", out)


class OnboardStepTests(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.env_path = os.path.join(self._tmpdir.name, ".env.example")
        with open(self.env_path, "w", encoding="utf-8") as f:
            f.write("EXAMPLES_HELLO=placeholder\n")

    def test_step_check_pass(self):
        fake = FakeOneClaw("test-key")
        result = cmd_onboard.step_check(fake, "default", self.env_path)
        self.assertTrue(result["ok"])
        self.assertEqual(result["name"], "CHECK")
        self.assertIn("EXAMPLES_HELLO", result["report"]["matched"])

    def test_step_check_missing_key(self):
        with open(self.env_path, "w", encoding="utf-8") as f:
            f.write("EXAMPLES_HELLO=x\nMISSING_KEY=y\n")
        fake = FakeOneClaw("test-key")
        result = cmd_onboard.step_check(fake, "default", self.env_path)
        self.assertFalse(result["ok"])
        self.assertIn("MISSING_KEY", result["detail"])

    def test_step_audit_over_limit_warns(self):
        secrets = [
            {"path": "s/%d" % i, "type": "generic", "version": 1,
             "created_at": "2026-01-01T00:00:00Z"}
            for i in range(12)
        ]
        fake = FakeOneClaw("test-key", secrets_by_vault={"vault-1": secrets})
        result = cmd_onboard.step_audit(fake, "default", max_secrets=10)
        self.assertTrue(result["ok"])  # warn, not fail
        self.assertTrue(result["over_limit"])
        self.assertTrue(result["warned"])
        self.assertEqual(result["total_secrets"], 12)

    def test_step_audit_within_limit(self):
        fake = FakeOneClaw("test-key")
        result = cmd_onboard.step_audit(fake, "default", max_secrets=10)
        self.assertTrue(result["ok"])
        self.assertFalse(result["over_limit"])
        self.assertEqual(result["total_secrets"], 3)

    def test_step_verify_pass(self):
        fake = FakeOneClaw("test-key")
        result = cmd_onboard.step_verify(fake, "default", path="examples/hello")
        self.assertTrue(result["ok"])
        self.assertEqual(result["masked"], "he************lt")
        self.assertNotIn("hello-from-vault", result["detail"])

    def test_orchestration_all_pass(self):
        fake = FakeOneClaw("test-key")
        # Narrow secrets so RUN injects only examples/hello for a fast probe.
        fake._secrets = {
            "vault-1": [
                {"path": "examples/hello", "type": "generic", "version": 1,
                 "created_at": "2026-01-01T00:00:00Z"},
            ],
        }
        passed, steps = cmd_onboard.run_onboard(
            fake, "default", self.env_path, path="examples/hello",
            max_secrets=10, skip_run=False)
        self.assertTrue(passed)
        self.assertEqual([s["name"] for s in steps],
                         ["CHECK", "AUDIT", "VERIFY", "RUN"])
        self.assertTrue(all(s["ok"] for s in steps))

    def test_orchestration_missing_key_fails(self):
        with open(self.env_path, "w", encoding="utf-8") as f:
            f.write("EXAMPLES_HELLO=x\nNOPE=y\n")
        fake = FakeOneClaw("test-key")
        passed, steps = cmd_onboard.run_onboard(
            fake, "default", self.env_path, skip_run=True)
        self.assertFalse(passed)
        self.assertEqual(len(steps), 1)
        self.assertEqual(steps[0]["name"], "CHECK")
        self.assertFalse(steps[0]["ok"])

    def test_orchestration_blast_radius_warn_continues(self):
        secrets = [
            {"path": "s/%d" % i, "type": "generic", "version": 1,
             "created_at": "2026-01-01T00:00:00Z"}
            for i in range(15)
        ]
        # Include examples/hello so CHECK + VERIFY still work.
        secrets[0] = {
            "path": "examples/hello", "type": "generic", "version": 1,
            "created_at": "2026-01-01T00:00:00Z",
        }
        fake = FakeOneClaw(
            "test-key",
            secrets_by_vault={"vault-1": secrets},
            secret_values={
                ("vault-1", "examples/hello"): "hello-from-vault",
            },
        )
        # Also map env names for s/1.. — CHECK only needs EXAMPLES_HELLO.
        passed, steps = cmd_onboard.run_onboard(
            fake, "default", self.env_path, path="examples/hello",
            max_secrets=10, skip_run=True)
        self.assertTrue(passed)
        self.assertEqual(len(steps), 3)
        self.assertTrue(steps[1]["warned"])
        self.assertTrue(steps[1]["over_limit"])

    def test_onboard_main_json_missing(self):
        with open(self.env_path, "w", encoding="utf-8") as f:
            f.write("MISSING_ONLY=x\n")
        fake = FakeOneClaw("test-key")
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.dict(os.environ, {"ONECLAW_API_KEY": "test-key"}), \
             mock.patch("vault_ops.cmd_onboard.OneClaw",
                        side_effect=lambda _k: fake), \
             mock.patch("sys.stdout", stdout), \
             mock.patch("sys.stderr", stderr):
            code = cmd_onboard.main(
                ["--env-file", self.env_path, "--json", "--skip-run"])
        self.assertEqual(code, 1)
        data = json.loads(stdout.getvalue())
        self.assertFalse(data["passed"])
        self.assertEqual(data["steps"][0]["name"], "CHECK")
        self.assertFalse(data["steps"][0]["ok"])


if __name__ == "__main__":
    sys.exit(0 if unittest.main(verbosity=2, exit=False).result.wasSuccessful() else 1)
