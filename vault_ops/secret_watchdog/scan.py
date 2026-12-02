"""Scan vault secret metadata and flag items past the rotation policy.

Age is measured from ``updated_at`` when present, otherwise ``created_at``.
That distinction matters: a secret that was rotated last week stays young even
if it was first created a year ago — using created_at alone produces false
positives (the main learning that drove this watchdog vs a flat stale list).
"""

import datetime

from .priority import is_never_rotated, prioritize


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


def age_days(reference_at, now):
    """Whole-day age from reference_at to now, or None if unknown."""
    ref = parse_timestamp(reference_at)
    if ref is None:
        return None
    return (now - ref).days


def effective_reference(secret):
    """Prefer updated_at (last rotation) over created_at (first write)."""
    updated = secret.get("updated_at")
    if updated:
        return updated, "updated_at"
    created = secret.get("created_at")
    if created:
        return created, "created_at"
    return None, None


def expires_info(secret, now):
    """Return (expires_at, expires_in_days, expired) from metadata if present."""
    expires_at = (
        secret.get("expires_at")
        or secret.get("expiry")
        or secret.get("expire_at")
    )
    exp = parse_timestamp(expires_at)
    if exp is None:
        return expires_at if isinstance(expires_at, str) else None, None, False
    delta = (exp - now).days
    return exp.strftime("%Y-%m-%dT%H:%M:%SZ"), delta, delta < 0


def normalize_secret(secret, vault, now, rotate_after_days):
    """Build a normalized scan record from one API/fixture secret object."""
    path = secret.get("path")
    version = secret.get("version")
    ref_value, ref_field = effective_reference(secret)
    age = age_days(ref_value, now)
    expires_at, expires_in_days, expired = expires_info(secret, now)
    never_rotated = is_never_rotated(version)
    past_threshold = age is not None and age >= rotate_after_days

    return {
        "vault_id": vault.get("id"),
        "vault_name": vault.get("name"),
        "path": path,
        "version": version,
        "type": secret.get("type"),
        "created_at": secret.get("created_at"),
        "updated_at": secret.get("updated_at"),
        "age_days": age,
        "age_reference": ref_field,
        "expires_at": expires_at,
        "expires_in_days": expires_in_days,
        "expired": expired,
        "never_rotated": never_rotated,
        "past_threshold": past_threshold,
    }


def should_flag(record):
    """Flag if past rotation age, expired, expiring soon, or never rotated."""
    if record.get("expired"):
        return True
    if record.get("past_threshold"):
        return True
    expires_in = record.get("expires_in_days")
    if expires_in is not None and expires_in <= 30:
        return True
    if record.get("never_rotated"):
        return True
    return False


def scan_vaults(client, vault_filter="", rotate_after_days=90, now=None,
                source="live"):
    """Scan one or all vaults via a client that exposes vaults()/list_secrets().

    *client* may be the live OneClaw client or a fixture snapshot adapter.
    """
    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=datetime.timezone.utc)
    else:
        now = now.astimezone(datetime.timezone.utc)

    all_records = []
    vaults_seen = []

    for vault in client.vaults():
        if vault_filter and vault_filter not in (vault["id"], vault.get("name")):
            continue
        vaults_seen.append({
            "id": vault.get("id"),
            "name": vault.get("name"),
        })
        secrets = client.list_secrets(vault["id"])
        for secret in secrets:
            all_records.append(
                normalize_secret(secret, vault, now, rotate_after_days)
            )

    flagged = [r for r in all_records if should_flag(r)]
    queue = prioritize(flagged, rotate_after_days)

    return {
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": source,
        "rotate_after_days": rotate_after_days,
        "vault_filter": vault_filter or None,
        "vaults_scanned": vaults_seen,
        "total_secrets": len(all_records),
        "flagged_count": len(queue),
        "priority_counts": _count_bands(queue),
        "rotation_queue": queue,
        "all_secrets": all_records,
    }


def _count_bands(queue):
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for item in queue:
        band = item.get("priority") or "LOW"
        counts[band] = counts.get(band, 0) + 1
    return counts
