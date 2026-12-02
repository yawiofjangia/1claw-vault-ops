"""Least-privilege violation detection for an access picture.

Three checks, each producing checklist items an owner can sign off:

1. **over_broad** — vault-wide / ``*`` grants (especially non-owner roles).
2. **dormant** — grant not used within ``dormant_after_days`` (or never used).
3. **prod_by_nonprod** — non-production principal can reach production secrets.
"""

from .collect import parse_timestamp

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

OWNER_ROLES = frozenset({"owner", "admin"})
NONPROD_ENVS = frozenset({
    "staging", "development", "dev", "test", "local", "ci", "unknown",
})
PROD_ENVS = frozenset({"production", "prod"})


def _is_prod_env(value):
    text = (value or "").lower()
    return text in PROD_ENVS or text.startswith("prod")


def _is_nonprod_env(value):
    text = (value or "").lower()
    if not text or text == "unknown":
        return True
    if _is_prod_env(text):
        return False
    return text in NONPROD_ENVS or any(
        m in text for m in ("stag", "dev", "test", "local", "ci")
    )


def _path_looks_prod(path):
    text = (path or "").lower()
    return text.startswith("prod/") or "/prod/" in text or text == "prod"


def days_since(ts, now):
    dt = parse_timestamp(ts)
    if dt is None:
        return None
    return (now - dt).days


def is_over_broad(grant):
    """Vault-wide or wildcard path grants count as over-broad."""
    if grant.get("scope") == "vault":
        return True
    paths = grant.get("paths") or []
    if "*" in paths or "/**" in paths:
        return True
    if len(paths) >= 5:
        # unusually wide path grant — still flag but milder severity later
        return True
    return False


def over_broad_severity(grant):
    role = (grant.get("permission") or "").lower()
    principal_role = ""
    # Prefer principal role if present on grant enrichment — fall back to permission
    if grant.get("principal_kind") == "human" and role in OWNER_ROLES:
        return "LOW"
    if role in OWNER_ROLES and grant.get("principal_kind") == "human":
        return "LOW"
    if _is_prod_env(grant.get("vault_environment")):
        return "CRITICAL" if role != "admin" else "HIGH"
    return "MEDIUM"


def dormant_info(grant, now, dormant_after_days):
    last_used = grant.get("last_used_at")
    if not last_used:
        return True, None, "never used (no last_used_at / audit evidence)"
    age = days_since(last_used, now)
    if age is None:
        return True, None, "unparseable last_used_at"
    if age >= dormant_after_days:
        return True, age, "unused for %d days (threshold %d)" % (
            age, dormant_after_days
        )
    return False, age, None


def prod_cross_env(grant):
    """Non-prod principal reaching prod vault or prod-looking paths."""
    principal_env = grant.get("principal_environment")
    if not _is_nonprod_env(principal_env):
        return False, []
    hits = []
    if _is_prod_env(grant.get("vault_environment")):
        hits.append("vault env=%s" % grant.get("vault_environment"))
    for path in grant.get("paths") or []:
        if path == "*" or _path_looks_prod(path):
            hits.append("path=%s" % path)
    return (bool(hits), hits)


def analyze_violations(picture, dormant_after_days=90, now=None):
    """Return violations + sign-off checklist from a collect_access() picture."""
    import datetime

    if now is None:
        now = parse_timestamp(picture.get("generated_at")) or \
            datetime.datetime.now(datetime.timezone.utc)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=datetime.timezone.utc)

    violations = []

    # Index principals for role context
    principals = {
        str(p.get("id")): p for p in (picture.get("principals") or [])
    }

    for grant in picture.get("grants") or []:
        enriched = dict(grant)
        principal = principals.get(str(grant.get("principal_id")), {})
        if principal:
            enriched.setdefault(
                "principal_name", principal.get("name") or grant.get("principal_id")
            )
            enriched.setdefault("principal_kind", principal.get("kind"))
            enriched.setdefault(
                "principal_environment", principal.get("environment")
            )
            enriched["principal_role"] = principal.get("role")

        # 1) over-broad
        if is_over_broad(enriched):
            # Owner vault-wide admin is expected — LOW / still listed for review
            role = (enriched.get("principal_role") or enriched.get("permission") or "").lower()
            if role in OWNER_ROLES and enriched.get("principal_kind") == "human":
                severity = "LOW"
                why = "owner/admin vault-wide grant (expected — still review annually)"
                action = "Confirm ownership still correct; no change required if still the vault owner."
            else:
                severity = over_broad_severity(enriched)
                why = "scope=%s paths=%s on vault %s" % (
                    enriched.get("scope"),
                    ",".join(enriched.get("paths") or []),
                    enriched.get("vault_name"),
                )
                action = "Narrow grant to explicit secret paths required by this principal."
            violations.append(_violation(
                "over_broad", severity, enriched, why, action,
            ))

        # 2) dormant
        dormant, age, reason = dormant_info(enriched, now, dormant_after_days)
        if dormant:
            severity = "HIGH" if age is None or age >= dormant_after_days * 2 else "MEDIUM"
            if _is_prod_env(enriched.get("vault_environment")) and age is None:
                severity = "CRITICAL"
            violations.append(_violation(
                "dormant", severity, enriched, reason or "dormant access",
                "Revoke unused grant or confirm business need and record last use.",
            ))

        # 3) prod accessed by non-prod
        cross, hits = prod_cross_env(enriched)
        if cross:
            violations.append(_violation(
                "prod_by_nonprod", "CRITICAL", enriched,
                "non-prod principal (%s) reaches production: %s" % (
                    enriched.get("principal_environment"), "; ".join(hits)
                ),
                "Remove prod path/vault access from staging/dev/ci principals.",
            ))

    violations.sort(
        key=lambda v: (
            SEVERITY_ORDER.get(v["severity"], 9),
            v["kind"],
            v.get("principal_name") or "",
            v.get("vault_name") or "",
        )
    )

    checklist = []
    for i, v in enumerate(violations, 1):
        checklist.append({
            "id": "check-%02d" % i,
            "violation_id": v["id"],
            "severity": v["severity"],
            "kind": v["kind"],
            "summary": v["summary"],
            "recommended_action": v["recommended_action"],
            "signed_off": False,
            "signed_off_by": None,
            "signed_off_at": None,
            "notes": "",
        })

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    by_kind = {"over_broad": 0, "dormant": 0, "prod_by_nonprod": 0}
    for v in violations:
        counts[v["severity"]] = counts.get(v["severity"], 0) + 1
        by_kind[v["kind"]] = by_kind.get(v["kind"], 0) + 1

    return {
        "dormant_after_days": dormant_after_days,
        "violation_count": len(violations),
        "severity_counts": counts,
        "kind_counts": by_kind,
        "violations": violations,
        "signoff_checklist": checklist,
    }


def _violation(kind, severity, grant, why, action):
    summary = "%s :: %s @ %s — %s" % (
        grant.get("principal_name") or grant.get("principal_id"),
        grant.get("principal_kind"),
        grant.get("vault_name"),
        why,
    )
    return {
        "id": "%s:%s" % (kind, grant.get("id")),
        "kind": kind,
        "severity": severity,
        "grant_id": grant.get("id"),
        "principal_id": grant.get("principal_id"),
        "principal_name": grant.get("principal_name"),
        "principal_kind": grant.get("principal_kind"),
        "principal_environment": grant.get("principal_environment"),
        "vault_id": grant.get("vault_id"),
        "vault_name": grant.get("vault_name"),
        "paths": list(grant.get("paths") or []),
        "permission": grant.get("permission"),
        "last_used_at": grant.get("last_used_at"),
        "summary": summary,
        "why": why,
        "recommended_action": action,
    }
