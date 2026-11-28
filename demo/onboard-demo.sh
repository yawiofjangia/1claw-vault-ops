#!/usr/bin/env bash
# Demo: agent onboarding runbook against the default 1Claw vault.
# Requires only ONECLAW_API_KEY in the environment.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [ -z "${ONECLAW_API_KEY:-}" ]; then
  echo "error: set ONECLAW_API_KEY to your 1Claw API key (<your-key>)" >&2
  exit 1
fi

echo "============================================================"
echo " 1claw-vault-ops — agent onboarding demo"
echo "============================================================"
echo
echo "This runbook walks an agent key through four gates before it"
echo "is trusted with injected secrets:"
echo
echo "  1. CHECK  — .env.example key names must exist in the vault"
echo "  2. AUDIT  — blast-radius of the key (warn if too wide)"
echo "  3. VERIFY — runtime fetch of examples/hello + secret.read audit"
echo "  4. RUN    — probe command with secrets injected (lengths only)"
echo
echo "Env file : demo/.env.example"
echo "Vault    : ${ONECLAW_VAULT:-default}"
echo

python3 -m vault_ops onboard \
  --vault "${ONECLAW_VAULT:-default}" \
  --env-file demo/.env.example \
  --path examples/hello \
  --max-secrets 10

echo
echo "Checklist summary printed above. Re-run with --json for CI."
