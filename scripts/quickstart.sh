#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="155"
SKILL_SLUG="sec-api-security-jwt-pitfalls"
REPO_URL="https://github.com/vbc-official/sec-api-security-jwt-pitfalls.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "JWT Signing & Verification Code" "Token issuance, middleware verification, and JWKS fetching logic."
  printf '  - %s: %s\n' "Token Lifecycle Policy" "Target TTLs for access/refresh tokens, logout behavior, and key rotation cadence."
  printf '  - %s: %s\n' "Issuer & Audience Values" "Expected iss URL and service-specific aud identifiers."
  printf '  - %s: %s\n' "Storage & Transport" "How clients store and send tokens (HttpOnly cookies vs. Authorization header)."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Hardened JWT verification middleware with pinned algorithms and mandatory iss/aud/exp checks."
  printf '%s\n' "2. [ ] Pinned JWKS fetcher with safe key rotation and caching."
  printf '%s\n' "3. [ ] Refresh-token rotation and revocation mechanism (JTI blocklist or user token_version)."
  printf '%s\n' "4. [ ] Negative test suite verifying rejection of alg=none, key confusion, expired, and cross-audience tokens."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac
