"""Collect the vault access picture from a live client or fixture snapshot.

Live mode prefers explicit grants/agents/api-keys endpoints when the API
exposes them. When those are unavailable, it synthesises principals and
grants from vault/secret visibility plus audit ``secret.read`` events so
the review still has a usable matrix. Fixture mode ships the full picture
pre-labelled.
"""

import datetime

from ..client import OneClawError


def parse_timestamp(value):
    """Parse an ISO-8601 timestamp; return None if missing or unparseable."""
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _utc_now(now):
    if now is None:
        return datetime.datetime.now(datetime.timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=datetime.timezone.utc)
    return now.astimezone(datetime.timezone.utc)


def _infer_environment(name_or_path):
    text = (name_or_path or "").lower()
    for marker in ("prod", "production"):
        if marker in text:
            return "production"
    for marker in ("stag", "staging"):
        if marker in text:
            return "staging"
    for marker in ("dev", "development", "test", "local"):
        if marker in text:
            return "development"
    return "unknown"


def _optional_list(fetcher, label, notes):
    try:
        items = fetcher()
        if items is None:
            return []
        return list(items)
    except OneClawError as e:
        notes.append("%s unavailable: %s" % (label, e))
        return None
    except Exception as e:
        notes.append("%s failed: %s" % (label, e))
        return None


def _principal_from_agent(agent):
    aid = agent.get("id") or agent.get("agent_id") or agent.get("name")
    name = agent.get("name") or agent.get("display_name") or aid
    env = (
        agent.get("environment")
        or agent.get("env")
        or _infer_environment(name)
    )
    return {
        "id": str(aid),
        "name": name,
        "kind": "agent",
        "environment": env,
        "role": agent.get("role") or "runtime",
        "source": "api",
    }


def _principal_from_key(key):
    kid = key.get("id") or key.get("key_id") or key.get("name")
    name = key.get("name") or key.get("label") or kid
    env = (
        key.get("environment")
        or key.get("env")
        or _infer_environment(name)
    )
    return {
        "id": str(kid),
        "name": name,
        "kind": "api_key",
        "environment": env,
        "role": key.get("role") or "reader",
        "source": "api",
    }


def _normalize_grant(raw, vault, principal_index):
    """Normalize a grant/share object into a common shape."""
    principal_id = (
        raw.get("principal_id")
        or raw.get("actor_id")
        or raw.get("agent_id")
        or raw.get("api_key_id")
        or raw.get("subject")
    )
    paths = raw.get("paths")
    if paths is None and raw.get("path"):
        paths = [raw.get("path")]
    if paths is None and raw.get("scope") in ("vault", "*", "all"):
        paths = ["*"]
    if paths is None:
        paths = ["*"]
    scope = raw.get("scope")
    if not scope:
        scope = "vault" if paths == ["*"] or "*" in paths else "path"

    principal = principal_index.get(str(principal_id)) if principal_id else None
    return {
        "id": raw.get("id") or "grant-%s-%s" % (vault.get("id"), principal_id),
        "principal_id": str(principal_id) if principal_id else "unknown",
        "principal_name": (principal or {}).get("name") or str(principal_id),
        "principal_kind": (principal or {}).get("kind") or raw.get("principal_kind")
            or raw.get("actor_type") or "unknown",
        "principal_environment": (principal or {}).get("environment") or "unknown",
        "vault_id": vault.get("id"),
        "vault_name": vault.get("name"),
        "vault_environment": vault.get("environment")
            or _infer_environment(vault.get("name")),
        "scope": scope,
        "paths": list(paths),
        "permission": raw.get("permission") or raw.get("role") or "read",
        "created_at": raw.get("created_at"),
        "last_used_at": raw.get("last_used_at") or raw.get("last_access_at"),
        "note": raw.get("note"),
        "source": raw.get("source") or "api",
    }


def _synthesize_from_audit(vaults, secrets_by_vault, events, notes):
    """Build principals + grants from secret.read audit evidence."""
    notes.append(
        "synthesised grants from audit secret.read events "
        "(explicit grants/shares endpoint not available)"
    )
    principals = {}
    grants = {}
    vault_by_id = {v["id"]: v for v in vaults}

    for event in events:
        action = (event.get("action") or "").lower()
        if "secret.read" not in action and action != "read":
            continue
        actor_id = (
            event.get("actor_id")
            or event.get("principal_id")
            or event.get("agent_id")
            or event.get("api_key_id")
            or "unknown-actor"
        )
        actor_id = str(actor_id)
        actor_type = (
            event.get("actor_type")
            or event.get("principal_kind")
            or "unknown"
        )
        path = event.get("path") or event.get("secret_path")
        vault_id = event.get("vault_id")
        if not vault_id and event.get("vault"):
            # resolve by name
            for v in vaults:
                if v.get("name") == event.get("vault"):
                    vault_id = v["id"]
                    break
        if not vault_id or not path:
            continue
        vault = vault_by_id.get(vault_id)
        if vault is None:
            continue

        if actor_id not in principals:
            principals[actor_id] = {
                "id": actor_id,
                "name": event.get("actor_name") or actor_id,
                "kind": actor_type if actor_type in ("agent", "api_key", "human")
                    else "unknown",
                "environment": _infer_environment(
                    event.get("actor_name") or actor_id
                ),
                "role": "observed",
                "source": "audit",
            }

        key = "%s|%s|%s" % (actor_id, vault_id, path)
        ts = event.get("timestamp") or event.get("created_at")
        if key not in grants:
            grants[key] = {
                "id": "audit-%s" % (abs(hash(key)) % (10 ** 10)),
                "principal_id": actor_id,
                "vault_id": vault_id,
                "scope": "path",
                "paths": [path],
                "permission": "read",
                "created_at": ts,
                "last_used_at": ts,
                "source": "audit",
            }
        else:
            prev = grants[key].get("last_used_at")
            if ts and (not prev or ts > prev):
                grants[key]["last_used_at"] = ts

    # Also record vault-wide visibility as a self-key grant for the caller.
    # Useful when audit is empty but the key can list secrets.
    return list(principals.values()), list(grants.values())


def collect_access(client, vault_filter="", audit_limit=100, now=None,
                   source="live"):
    """Return a normalized access picture ready for violation analysis."""
    now = _utc_now(now)
    notes = []
    vaults_seen = []
    secrets_flat = []
    secrets_by_vault = {}

    for vault in client.vaults():
        if vault_filter and vault_filter not in (vault["id"], vault.get("name")):
            continue
        env = vault.get("environment") or _infer_environment(vault.get("name"))
        entry = {
            "id": vault.get("id"),
            "name": vault.get("name"),
            "environment": env,
        }
        vaults_seen.append(entry)
        secrets = client.list_secrets(vault["id"])
        secrets_by_vault[vault["id"]] = secrets
        for secret in secrets:
            secrets_flat.append({
                "vault_id": vault.get("id"),
                "vault_name": vault.get("name"),
                "vault_environment": env,
                "path": secret.get("path"),
                "type": secret.get("type"),
                "version": secret.get("version"),
                "created_at": secret.get("created_at"),
                "updated_at": secret.get("updated_at"),
            })

    # Principals
    principals = []
    principal_index = {}

    if hasattr(client, "principals"):
        for p in client.principals():
            principals.append(dict(p))
            principal_index[str(p["id"])] = principals[-1]
    else:
        agents = _optional_list(client.list_agents, "agents", notes)
        keys = _optional_list(client.list_api_keys, "api_keys", notes)
        if agents:
            for agent in agents:
                p = _principal_from_agent(agent)
                principals.append(p)
                principal_index[p["id"]] = p
        if keys:
            for key in keys:
                p = _principal_from_key(key)
                principals.append(p)
                principal_index[p["id"]] = p

    # Grants
    grants_raw = []
    used_explicit = False
    if hasattr(client, "all_grants"):
        grants_raw = list(client.all_grants())
        used_explicit = True
    else:
        any_ok = False
        any_attempted = False
        for vault in vaults_seen:
            any_attempted = True
            items = _optional_list(
                lambda v=vault: client.list_grants(v["id"]),
                "grants[%s]" % vault["name"],
                notes,
            )
            if items is not None:
                any_ok = True
                for item in items:
                    item = dict(item)
                    item.setdefault("vault_id", vault["id"])
                    grants_raw.append(item)
        used_explicit = any_ok
        if any_attempted and not any_ok:
            grants_raw = []

    events = []
    try:
        events = list(client.audit_events(limit=audit_limit))
    except OneClawError as e:
        notes.append("audit events unavailable: %s" % e)
        events = []

    if not used_explicit or not grants_raw:
        synth_principals, synth_grants = _synthesize_from_audit(
            vaults_seen, secrets_by_vault, events, notes
        )
        for p in synth_principals:
            if p["id"] not in principal_index:
                principals.append(p)
                principal_index[p["id"]] = p
        if not grants_raw:
            grants_raw = synth_grants

    # Enrich last_used_at from audit when grant lacks it
    last_use = {}
    for event in events:
        action = (event.get("action") or "").lower()
        if "secret.read" not in action and action != "read":
            continue
        actor_id = str(
            event.get("actor_id")
            or event.get("principal_id")
            or event.get("agent_id")
            or ""
        )
        path = event.get("path") or event.get("secret_path") or ""
        vault_id = event.get("vault_id") or ""
        ts = event.get("timestamp") or event.get("created_at")
        if not actor_id or not ts:
            continue
        for key in (
            "%s|%s|%s" % (actor_id, vault_id, path),
            "%s|%s|*" % (actor_id, vault_id),
            actor_id,
        ):
            prev = last_use.get(key)
            if not prev or ts > prev:
                last_use[key] = ts

    grants = []
    for raw in grants_raw:
        vault_id = raw.get("vault_id")
        vault = next((v for v in vaults_seen if v["id"] == vault_id), None)
        if vault is None:
            # may be filtered out
            continue
        grant = _normalize_grant(raw, vault, principal_index)
        if not grant.get("last_used_at"):
            for path in grant["paths"]:
                key = "%s|%s|%s" % (grant["principal_id"], vault_id, path)
                if key in last_use:
                    grant["last_used_at"] = last_use[key]
                    break
            if not grant.get("last_used_at"):
                wild = "%s|%s|*" % (grant["principal_id"], vault_id)
                grant["last_used_at"] = last_use.get(wild) or last_use.get(
                    grant["principal_id"]
                )
        grants.append(grant)

    # Expand access matrix: principal × reachable secret paths
    matrix = []
    secret_paths_by_vault = {
        vid: [s.get("path") for s in secrets_by_vault.get(vid, [])]
        for vid in secrets_by_vault
    }
    for grant in grants:
        reachable = []
        available = secret_paths_by_vault.get(grant["vault_id"], [])
        if grant["scope"] == "vault" or "*" in grant["paths"]:
            reachable = list(available)
        else:
            for path in grant["paths"]:
                if path in available:
                    reachable.append(path)
                else:
                    # still list the granted path even if secret missing
                    reachable.append(path)
        matrix.append({
            "principal_id": grant["principal_id"],
            "principal_name": grant["principal_name"],
            "principal_kind": grant["principal_kind"],
            "principal_environment": grant["principal_environment"],
            "vault_id": grant["vault_id"],
            "vault_name": grant["vault_name"],
            "permission": grant["permission"],
            "scope": grant["scope"],
            "paths": list(reachable),
            "grant_id": grant["id"],
            "last_used_at": grant.get("last_used_at"),
        })

    return {
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": source,
        "vault_filter": vault_filter or None,
        "vaults": vaults_seen,
        "secrets": secrets_flat,
        "principals": principals,
        "grants": grants,
        "access_matrix": matrix,
        "audit_events": [
            {
                "action": e.get("action"),
                "actor_id": e.get("actor_id") or e.get("principal_id"),
                "actor_type": e.get("actor_type"),
                "vault_id": e.get("vault_id"),
                "path": e.get("path") or e.get("secret_path"),
                "timestamp": e.get("timestamp") or e.get("created_at"),
            }
            for e in events
        ],
        "collector_notes": notes,
        "total_secrets": len(secrets_flat),
        "total_principals": len(principals),
        "total_grants": len(grants),
    }
