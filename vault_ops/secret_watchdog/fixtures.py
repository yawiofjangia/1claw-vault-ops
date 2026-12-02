"""Load labelled fixture vault snapshots for deterministic demo mode."""

import json
import os

# Default fixture lives in the repo-root fixtures/ directory.
_REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
DEFAULT_FIXTURE = os.path.join(_REPO_ROOT, "fixtures", "vault_snapshot.json")


class FixtureClient:
    """Drop-in stand-in for OneClaw that serves vault/secret metadata from JSON.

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

    def vaults(self):
        return list(self._vaults)

    def list_secrets(self, vault_id):
        return list(self._secrets.get(vault_id) or [])

    def find_vault(self, name_or_id):
        for vault in self._vaults:
            if vault["id"] == name_or_id or vault.get("name") == name_or_id:
                return vault
        raise KeyError("vault not found in fixture: %s" % name_or_id)
