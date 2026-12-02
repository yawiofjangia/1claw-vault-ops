# 1claw-vault-ops

`1claw-vault-ops` is a stdlib-only Python CLI that talks to the [1Claw](https://1claw.co) vault API through one shared client: inject secrets into a child process, audit a key’s blast radius (metadata only), check which secrets are due for rotation (`rotate-check`, metadata only), score a prioritized rotation queue (`secret-watchdog`), review team access as a least-privilege matrix (`access-review`), fetch a masked greeting as a tiny agent would, diff `.env` key names against vault secret names, and run an end-to-end agent onboarding checklist that chains those gates into a single pass/fail runbook. It merges and supersedes the earlier single-purpose tools — `1claw-env-run`, `1claw-access-audit`, `1claw-agent-hello`, `1claw-env-diff`, and (per admin feedback, 2026-12-02) `1claw-secret-watchdog` + `1claw-access-review` — into one shared client and one entry point (`python3 -m vault_ops`).

## Merged in 2026-12-02 (per admin feedback)

Admin feedback disqualified the standalone `1claw-secret-watchdog` and `1claw-access-review` projects as overlapping with vault-ops’ already-scored `rotate-check` and blast-radius `audit`. Both tools are now first-class subcommands here. They are **not** duplicates of the scored features:

| Existing | New (merged) | What is new |
|----------|--------------|-------------|
| `rotate-check` | `secret-watchdog` | Ages from `updated_at` (not just `created_at`); honour `expires_at`; numeric risk score + CRITICAL/HIGH/MEDIUM/LOW band; recommended action; Markdown/JSON rotation reports + queue |
| `audit` (blast radius of *this* key) | `access-review` | Team **who → what** access matrix across principals; over_broad / dormant / prod_by_nonprod violations; owner sign-off checklist |

Both keep a deterministic `--demo` mode (labelled fixtures, no API key). Existing demo flows (`onboard`, `rotate-check`, YouTube video) are unchanged.

### Demo: secret-watchdog

```bash
python3 -m vault_ops secret-watchdog --demo --dry-run
```

Sample verdict (7 secrets scanned → **4 flagged**, CRITICAL `prod/stripe-secret` score **105**):

```
1Claw secret watchdog  [FIXTURE DATA]
======================================
Generated : 2026-12-01T12:00:00Z
Source    : fixture
Threshold : rotate after 90 days

Scanned 7 secret(s) across 2 vault(s); 4 flagged.
Priority  : CRITICAL=1  HIGH=3  MEDIUM=0  LOW=0

Prioritized rotation queue
-------------------------
  1. [CRITICAL score=105] prod :: prod/stripe-secret  age=487d (via updated_at)  v4 EXPIRED
     action: Rotate immediately — secret is past its expires_at timestamp.
     why: past explicit expiry; age >= 3x rotation threshold; sensitive path heuristic
  ...
Watchdog: 4 flagged for rotation.
```

### Demo: access-review

```bash
python3 -m vault_ops access-review --demo --dry-run
```

Sample verdict (**7 grants → 7 violations**, **4 CRITICAL**):

```
1Claw access review  [FIXTURE DATA]
====================================
Picture   : 2 vault(s), 5 secret(s), 5 principal(s), 7 grant(s)
Violations: 7  (CRITICAL=4 HIGH=1 MEDIUM=1 LOW=1)
By kind   : over_broad=2  dormant=3  prod_by_nonprod=2
...
Review: 7 violation(s) need owner sign-off.
```

## Agent onboarding scenario

Hand an agent a scoped key only after the vault is ready, the blast radius is acceptable, a runtime fetch is audited, and a probe proves injection works — without ever printing a secret value:

```bash
export ONECLAW_API_KEY=<your-key>
python3 -m vault_ops onboard \
  --vault default \
  --env-file demo/.env.example \
  --path examples/hello \
  --max-secrets 10
```

Example output:

```
Agent onboarding checklist
==========================
1. [PASS] CHECK — all 1 env key(s) present in vault 'default'
2. [PASS] AUDIT — blast radius OK: key can reach 3 secret(s) across 1 vault(s) (limit 10)
3. [PASS] VERIFY — fetched examples/hello masked=he**********lt (16 chars); secret.read audited at 2026-11-28T00:00:00Z
1claw-env-run: injected 3 secret(s) from 1Claw vault 'default': API_KEYS_OPENAI, DB_PASSWORD, EXAMPLES_HELLO
probe: EXAMPLES_HELLO is set (len=16)
4. [PASS] RUN — probe exited 0; injected 3 secret(s): API_KEYS_OPENAI, DB_PASSWORD, EXAMPLES_HELLO

Result: ALL PASSED
```

Or use the shipped demo script (same flow, with a short header):

```bash
export ONECLAW_API_KEY=<your-key>
./demo/onboard-demo.sh
```

## Weekly vault hygiene scenario

Run a weekly (or CI) hygiene pass that measures blast radius, then fails the job when any secret is past the rotation age threshold — both steps are metadata-only and safe to schedule:

```bash
export ONECLAW_API_KEY=<your-key>
python3 -m vault_ops audit
python3 -m vault_ops rotate-check --max-age-days 90
```

Example `rotate-check` output when something is overdue:

```
1Claw rotation check
====================
Generated : 2026-04-01T12:00:00Z
Threshold : max age 90 days

Vault: default (vault-1)
  - db/password  age=120d  v2  created 2025-12-01  [STALE]
  - api-keys/openai  age=200d  v1  created 2025-09-13  [STALE] [NEVER ROTATED]

Rotation check: 5 secret(s) checked, 2 stale, 1 never rotated.
```

Exit `1` when at least one secret is stale (fail the CI job); exit `0` when everything is within policy.

## Install / run

No third-party packages. Python 3.8+.

```bash
cd 1claw-vault-ops
export ONECLAW_API_KEY=<your-key>   # personal or agent key from the 1Claw dashboard
python3 -m vault_ops --help
```

Optional: `ONECLAW_VAULT` (default vault name), `ONECLAW_BASE_URL` (default `https://api.1claw.co`).

## Subcommands

### `run` — inject secrets and exec a command

Same behaviour as `1claw-env-run`. Secrets are fetched at launch, injected into the child environment, never written to disk, never printed (names only on stderr). Exit code is the child’s.

```bash
python3 -m vault_ops run -- printenv EXAMPLES_HELLO
python3 -m vault_ops run --vault prod --prefix APP_ -- npm start
python3 -m vault_ops run --only examples/hello,db/password -- ./app
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--vault` | `default` / `$ONECLAW_VAULT` | Vault name or id |
| `--prefix` | `""` | Prefix on every injected variable name |
| `--only` | all | Comma-separated secret paths to inject |
| command after `--` | required | Child argv |

Secret paths become env names: upper-cased, non-alphanumeric → `_` (e.g. `api-keys/openai` → `API_KEYS_OPENAI`).

### `audit` — blast-radius report (metadata only)

Same behaviour as `1claw-access-audit`. Lists vaults and secret metadata; never calls get-secret. Ends with a blast-radius line.

```bash
python3 -m vault_ops audit
python3 -m vault_ops audit --vault prod --json
python3 -m vault_ops audit --audit-limit 20
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--vault` | all | Restrict to one vault (name or id) |
| `--audit-limit` | `10` | Recent audit events to summarise |
| `--json` | off | Machine-readable report |

### `rotate-check` — rotation / staleness report (metadata only)

Lists secrets whose `created_at` age exceeds `--max-age-days` (`[STALE]`) and/or whose `version` is still `<= 1` (`[NEVER ROTATED]`). Uses list-secrets metadata only — never calls get-secret. Exit `1` when any secret is stale; exit `0` when none are.

```bash
python3 -m vault_ops rotate-check
python3 -m vault_ops rotate-check --max-age-days 90
python3 -m vault_ops rotate-check --vault prod --json
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--vault` | all | Restrict to one vault (name or id) |
| `--max-age-days` | `90` | Flag secrets older than this many days |
| `--json` | off | Machine-readable report |

### `secret-watchdog` — prioritized rotation queue (merged 2026-12-02)

Scans secret **metadata** (never values), ages from `updated_at` when present, scores risk, and emits a prioritized queue plus Markdown/JSON reports. Distinct from `rotate-check` (flat STALE/NEVER ROTATED CI gate).

```bash
python3 -m vault_ops secret-watchdog --demo
python3 -m vault_ops secret-watchdog --demo --dry-run --fail-on-flagged
python3 -m vault_ops secret-watchdog --vault prod --rotate-after-days 60
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--vault` | all / `$ONECLAW_VAULT` | Restrict to one vault |
| `--rotate-after-days` | `90` / `$ROTATE_AFTER_DAYS` | Age threshold |
| `--out-dir` | `reports` | Report output directory |
| `--demo` | off | Use labelled fixture snapshot |
| `--dry-run` | off | Print only; do not write files |
| `--json` | off | Full JSON report on stdout |
| `--fail-on-flagged` | off | Exit `1` when queue non-empty |

### `access-review` — team access matrix (merged 2026-12-02)

Builds a who→what access picture, flags least-privilege violations (over_broad / dormant / prod_by_nonprod), and writes an owner sign-off checklist. Distinct from `audit` (blast radius of the key you are holding).

```bash
python3 -m vault_ops access-review --demo
python3 -m vault_ops access-review --demo --dry-run --fail-on-violations
python3 -m vault_ops access-review --vault prod --dormant-after-days 60
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--vault` | all / `$ONECLAW_VAULT` | Restrict to one vault |
| `--dormant-after-days` | `90` / `$DORMANT_AFTER_DAYS` | Unused-grant threshold |
| `--audit-limit` | `100` | Audit events for usage evidence |
| `--out-dir` | `reports` | Report output directory |
| `--demo` | off | Use labelled fixture snapshot |
| `--dry-run` | off | Print only; do not write files |
| `--json` | off | Full JSON report on stdout |
| `--fail-on-violations` | off | Exit `1` when any violation found |

### `hello` — agent greeting demo

Same behaviour as `1claw-agent-hello`. Fetches a secret at runtime, displays it masked, then shows the matching `secret.read` audit event.

```bash
python3 -m vault_ops hello --name Ada
python3 -m vault_ops hello --vault default --path examples/hello
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--name` | `friend` | Who the agent greets |
| `--vault` | `default` / `$ONECLAW_VAULT` | Vault name or id |
| `--path` | `examples/hello` | Secret path to fetch |

### `diff` — `.env` key names vs vault secret names

Same behaviour as `1claw-env-diff`. Names only; uses list-secrets only. Exit `1` when keys are missing from the vault; exit `2` on usage errors.

```bash
python3 -m vault_ops diff --env-file .env.example
python3 -m vault_ops diff --vault prod --env-file .env --prefix APP_ --json
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--vault` | `default` / `$ONECLAW_VAULT` | Vault name or id |
| `--env-file` | `.env` | Local dotenv path |
| `--prefix` | `""` | Must match the prefix used with `run` |
| `--json` | off | Machine-readable report |

### `onboard` — agent onboarding runbook (new)

Provisions confidence for one agent end to end and prints a numbered pass/fail checklist:

1. **CHECK** — diff `--env-file` against the vault; **fail** if any key is missing
2. **AUDIT** — blast radius of the key; **warn** (do not fail) if secrets > `--max-secrets`
3. **VERIFY** — fetch `--path` (masked) and confirm a `secret.read` audit event
4. **RUN** — inject secrets and run a length-only probe (skip with `--skip-run`)

Exit `0` only if all executed steps pass; otherwise `1`.

```bash
python3 -m vault_ops onboard
python3 -m vault_ops onboard --env-file demo/.env.example --max-secrets 5 --json
python3 -m vault_ops onboard --skip-run
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--vault` | `default` / `$ONECLAW_VAULT` | Vault name or id |
| `--env-file` | `demo/.env.example` | Env example to check |
| `--prefix` | `""` | Path→env mapping prefix |
| `--path` | `examples/hello` | Greeting secret for VERIFY |
| `--max-secrets` | `10` | Blast-radius warn threshold |
| `--json` | off | Machine-readable checklist |
| `--skip-run` | off | Stop after step 3 |

## Security notes

- **Values never touch disk.** Fetched secrets live only in the process environment of the child (for `run` / onboard step 4) or are shown masked (for `hello` / VERIFY). Diff and audit never call get-secret.
- **API key from the environment only.** Read from `ONECLAW_API_KEY`, never from a file, never printed. Prefer a scoped agent key for runtime agents; use a personal key for admin/onboarding.
- **Audit trail.** Every `secret.read` is recorded by 1Claw; `hello` and onboard VERIFY read that event back so access is demonstrably logged.
- **Scoped agent keys.** Use `audit` / onboard AUDIT to measure blast radius before handing a key to an agent; shrink the key’s reach if the warning fires.
- **`rotate-check` / `secret-watchdog` / `access-review` are metadata-only.** They never fetch secret values, so they are safe to run in CI on a schedule.
- **`access-review` never prints secret values.** The matrix lists paths and principals only.

## Tests

Offline only — mocks the client layer / uses labelled fixtures, no network, no API key required (existing vault-ops tests + ported secret-watchdog / access-review suites + `tests/test_merged_cli.py`):

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT © 2026 Yongze Jiang
