# MERGE-NOTES — secret-watchdog + access-review → vault-ops

**Date:** 2026-12-02  
**Target:** `1claw-vault-ops` v1.2.0 (`yawiofjangia/1claw-vault-ops`, branch `master`)  
**Reason:** Admin disqualified standalone `1claw-secret-watchdog` and `1claw-access-review` as overlapping scored vault-ops features; merge into this repo instead of new projects.

## What was merged

| Source | Vault-ops subcommand | Package |
|--------|----------------------|---------|
| `1claw-secret-watchdog` | `secret-watchdog` | `vault_ops/secret_watchdog/` + `cmd_secret_watchdog.py` |
| `1claw-access-review` | `access-review` | `vault_ops/access_review/` + `cmd_access_review.py` |

Shared `vault_ops.client.OneClaw` gained optional `list_agents` / `list_api_keys` / `list_grants` for live access-review. Fixture snapshots live under `fixtures/`. Existing subcommands (`run`, `audit`, `hello`, `diff`, `onboard`, `rotate-check`) and the YouTube demo flow are unchanged.

### New vs already-scored features

- **`secret-watchdog` ≠ `rotate-check`:** priority scores, `updated_at`-based age, expiry handling, CRITICAL/HIGH bands, recommended actions, report files — not a flat STALE list.
- **`access-review` ≠ `audit`:** team who→what matrix + least-privilege violations + sign-off checklist — not blast radius of the calling key.

## Test counts

| Suite | Count |
|-------|------:|
| Pre-merge vault-ops | 34 |
| Ported secret-watchdog | 22 |
| Ported access-review | 23 |
| New `test_merged_cli.py` | 3 |
| **Total** | **82** |

```bash
python3 -m unittest discover -s tests -v
# Ran 82 tests … OK
```

## Demo commands (gate verdicts)

```bash
python3 -m vault_ops secret-watchdog --demo --dry-run
# → 7 secrets, 4 flagged; CRITICAL prod/stripe-secret score=105

python3 -m vault_ops access-review --demo --dry-run
# → 7 grants → 7 violations, CRITICAL=4
```

## Dashboard PROJECT submission wording

Use this when (re)submitting **vault-ops** as a PROJECT on the 1Claw dashboard — code-only merge done; do not create new repos:

> **Merged per admin feedback (2026-12-02):** standalone secret-watchdog and access-review were disqualified as overlapping scored vault-ops features. Both are now vault-ops subcommands (`secret-watchdog`, `access-review`) in this same repo — not duplicate rotate-check / blast-radius audit. New capabilities: prioritized rotation queue with risk scores (ages from updated_at, expiry-aware, CRITICAL prod/stripe-secret score 105 on fixture) and team access matrix → least-privilege violations with owner sign-off (7 grants → 7 violations / 4 CRITICAL on fixture). Existing onboard / rotate-check / YouTube demo flow unchanged. 82 offline tests pass. Repo: https://github.com/yawiofjangia/1claw-vault-ops
