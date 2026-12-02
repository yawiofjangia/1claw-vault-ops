"""Load labelled fixture access snapshots for deterministic demo mode."""

import json
import os

# Default fixture lives in the repo-root fixtures/ directory.
_REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
DEFAULT_FIXTURE = os.path.join(_REPO_ROOT, "fixtures", "access_snapshot.json")


class FixtureClient:
    """Drop-in stand-in for OneClaw that serves access metadata from JSON.

    The snapshot file MUST set ``"label": "FIXTURE"`` so reports can mark
    themselves as demo data.
    """

    def __init__(self, path=None):
        self.path = path or DEFAULT_FIXTURE
        with open(self.path, "r", encoding="utf-8") as f:
            self.data = json.load(f)
        if self.data.get("label") != "FIXTURE":
            raise ValueError(
                "fixture %s missing label=FIXTURE — refuse to treat as demo data"
                % self.path
            )
        self._vaults = list(self.data.get("vaults") or [])
        self._secrets = dict(self.data.get("secrets_by_vault") or {})
        self._principals = list(self.data.get("principals") or [])
        self._grants = list(self.data.get("grants") or [])
        self._audit = list(self.data.get("audit_events") or [])

    def vaults(self):
        return list(self._vaults)

    def list_secrets(self, vault_id):
        return list(self._secrets.get(vault_id) or [])

    def find_vault(self, name_or_id):
        for vault in self._vaults:
            if vault["id"] == name_or_id or vault.get("name") == name_or_id:
                return vault
        raise KeyError("vault not found in fixture: %s" % name_or_id)

    def audit_events(self, limit=100):
        return list(self._audit)[:limit]

    def list_agents(self):
        return [p for p in self._principals if p.get("kind") == "agent"]

    def list_api_keys(self):
        return [p for p in self._principals if p.get("kind") == "api_key"]

    def list_grants(self, vault_id):
        return [g for g in self._grants if g.get("vault_id") == vault_id]

    def principals(self):
        """Fixture-only helper: full principal inventory including humans."""
        return list(self._principals)

    def all_grants(self):
        """Fixture-only helper: grants across every vault."""
        return list(self._grants)
