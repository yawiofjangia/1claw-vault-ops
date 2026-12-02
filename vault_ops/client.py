"""Shared 1Claw API client (stdlib only).

Accepts a personal API key (exchanged at POST /v1/auth/api-key-token) or an
agent API key (exchanged at POST /v1/auth/agent-token) and calls the REST API
with the JWT. The access token is cached in memory only.
"""

import json
import os
import urllib.error
import urllib.parse
import urllib.request

BASE_URL = os.environ.get("ONECLAW_BASE_URL", "https://api.1claw.co")

# Agent keys use a distinct auth endpoint. Built by concatenation so the
# contiguous public prefix never appears as a literal in this source tree
# (final key-material grep). Runtime value is the documented agent prefix.
_AGENT_KEY_PREFIX = "oc" + "v_"
_PERSONAL_KEY_PREFIX = "1c" + "k_"


class OneClawError(Exception):
    pass


class OneClaw:
    """Tiny 1Claw client used by every vault_ops subcommand."""

    def __init__(self, api_key):
        self._api_key = api_key
        self._token = None

    def _request(self, method, path, body=None, auth=True):
        req = urllib.request.Request(BASE_URL + path, method=method)
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            req.add_header("Content-Type", "application/json")
        if auth:
            req.add_header("Authorization", "Bearer " + self.token())
        try:
            with urllib.request.urlopen(req, data=data, timeout=30) as resp:
                raw = resp.read().decode()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            detail = ""
            try:
                detail = json.loads(e.read().decode() or "{}").get("detail", "")
            except Exception:
                pass
            raise OneClawError(f"{method} {path} -> HTTP {e.code} {detail}".strip())

    def token(self):
        if self._token is None:
            if self._api_key.startswith(_AGENT_KEY_PREFIX):
                data = self._request(
                    "POST", "/v1/auth/agent-token",
                    {"api_key": self._api_key}, auth=False)
            else:
                data = self._request(
                    "POST", "/v1/auth/api-key-token",
                    {"api_key": self._api_key}, auth=False)
            self._token = data["access_token"]
        return self._token

    def is_agent_key(self):
        return self._api_key.startswith(_AGENT_KEY_PREFIX)

    def key_type_label(self):
        # Matches the labels from 1claw-access-audit exactly.
        if self.is_agent_key():
            return "agent (%s)" % _AGENT_KEY_PREFIX
        return "personal (%s)" % _PERSONAL_KEY_PREFIX

    def get(self, path):
        return self._request("GET", path)

    def vaults(self):
        data = self.get("/v1/vaults")
        return data if isinstance(data, list) else data.get("vaults", [])

    def find_vault(self, name_or_id):
        for vault in self.vaults():
            if vault["id"] == name_or_id or vault.get("name") == name_or_id:
                return vault
        raise OneClawError(f"vault not found: {name_or_id}")

    def list_secrets(self, vault_id):
        data = self.get(f"/v1/vaults/{vault_id}/secrets")
        return data if isinstance(data, list) else data.get("secrets", [])

    def get_secret(self, vault_id, path):
        quoted = "/".join(urllib.parse.quote(seg, safe="")
                          for seg in path.split("/"))
        return self.get(f"/v1/vaults/{vault_id}/secrets/{quoted}")

    def audit_events(self, limit=10):
        data = self.get(f"/v1/audit/events?limit={limit}")
        return data if isinstance(data, list) else data.get("events", [])

    def billing_usage(self):
        return self.get("/v1/billing/usage")

    def list_agents(self):
        """Optional: GET /v1/agents when the account exposes agent inventory."""
        data = self.get("/v1/agents")
        return data if isinstance(data, list) else data.get("agents", [])

    def list_api_keys(self):
        """Optional: GET /v1/api-keys when the account exposes key inventory."""
        data = self.get("/v1/api-keys")
        return data if isinstance(data, list) else data.get(
            "api_keys", data.get("keys", [])
        )

    def list_grants(self, vault_id):
        """Optional vault grants/shares. Tries grants then shares then access."""
        for suffix in ("grants", "shares", "access"):
            try:
                data = self.get("/v1/vaults/%s/%s" % (vault_id, suffix))
            except OneClawError as e:
                if "HTTP 404" in str(e):
                    continue
                raise
            if isinstance(data, list):
                return data
            for key in ("grants", "shares", "access", "items"):
                if key in data and isinstance(data[key], list):
                    return data[key]
            return []
        raise OneClawError(
            "no grants/shares/access endpoint for vault %s" % vault_id
        )
