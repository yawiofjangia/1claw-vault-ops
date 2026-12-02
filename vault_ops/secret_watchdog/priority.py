"""Risk priority scoring for secrets past the rotation threshold.

Distinct from vault-ops rotate-check (which only emits STALE / NEVER ROTATED
flags): this module assigns a numeric score, a CRITICAL/HIGH/MEDIUM/LOW band,
and a concrete recommended action so operators get a *queue*, not a flat list.
"""

import re

# Path tokens that raise blast-radius / credential sensitivity.
_SENSITIVE_RE = re.compile(
    r"(prod|production|live|api[-_]?key|password|passwd|token|credential|"
    r"secret|private|stripe|aws|gcp|azure|openai|db)",
    re.IGNORECASE,
)

PRIORITY_BANDS = (
    (80, "CRITICAL"),
    (55, "HIGH"),
    (30, "MEDIUM"),
    (0, "LOW"),
)


def band_for_score(score):
    for threshold, label in PRIORITY_BANDS:
        if score >= threshold:
            return label
    return "LOW"


def is_never_rotated(version):
    try:
        return int(version) <= 1
    except (TypeError, ValueError):
        return True


def path_is_sensitive(path):
    if not path:
        return False
    return bool(_SENSITIVE_RE.search(path))


def score_secret(item, rotate_after_days):
    """Compute (score, reasons) for one scanned secret dict.

    Expected keys on *item*: age_days, expires_in_days, expired, never_rotated,
    path, past_threshold.
    """
    score = 0
    reasons = []

    if item.get("expired"):
        score += 50
        reasons.append("past explicit expiry")
    elif item.get("expires_in_days") is not None:
        days_left = item["expires_in_days"]
        if days_left <= 7:
            score += 35
            reasons.append("expires within 7 days")
        elif days_left <= 30:
            score += 20
            reasons.append("expires within 30 days")

    age = item.get("age_days")
    if age is not None and rotate_after_days > 0:
        ratio = age / float(rotate_after_days)
        if ratio >= 3:
            score += 40
            reasons.append("age >= 3x rotation threshold")
        elif ratio >= 2:
            score += 25
            reasons.append("age >= 2x rotation threshold")
        elif ratio > 1:
            score += 15
            reasons.append("past rotation threshold")
        elif item.get("past_threshold"):
            score += 10
            reasons.append("at/past rotation threshold")

    if item.get("never_rotated"):
        score += 15
        reasons.append("never rotated (version <= 1)")

    if path_is_sensitive(item.get("path")):
        score += 15
        reasons.append("sensitive path heuristic")

    if not reasons and item.get("past_threshold"):
        reasons.append("past rotation threshold")

    return score, reasons


def recommend_action(item, band):
    """Human-readable next step for operators / CI annotations."""
    if item.get("expired"):
        return "Rotate immediately — secret is past its expires_at timestamp."
    if band == "CRITICAL":
        return "Rotate within 24h; revoke old version after cutover."
    if band == "HIGH":
        return "Schedule rotation this week; verify dependents before swap."
    if item.get("never_rotated"):
        return "Perform first rotation and bump version; confirm updated_at advances."
    if band == "MEDIUM":
        return "Queue for next rotation window; keep monitoring age."
    return "Monitor; rotate at next maintenance window."


def prioritize(flagged, rotate_after_days):
    """Attach score/band/action and return a queue sorted highest-first."""
    queue = []
    for item in flagged:
        score, reasons = score_secret(item, rotate_after_days)
        band = band_for_score(score)
        entry = dict(item)
        entry["priority_score"] = score
        entry["priority"] = band
        entry["reasons"] = reasons
        entry["recommended_action"] = recommend_action(entry, band)
        queue.append(entry)

    queue.sort(
        key=lambda e: (-e["priority_score"], -(e.get("age_days") or 0),
                       e.get("path") or ""),
    )
    return queue
