#!/usr/bin/env python3
"""Python runner and input validator for sec-api-security-jwt-pitfalls."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
  "id": "155",
  "slug": "sec-api-security-jwt-pitfalls",
  "title": "Fixing JWT Signing, Expiration, Audience, and Revocation Pitfalls",
  "description": "Audits and hardens JSON Web Token (JWT) implementations against algorithm confusion, missing claim validation, secret weakness, token leakage, and lack of revocation.",
  "category": "Cybersecurity & AppSec",
  "language": "en",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "JWT Signing & Verification Code",
      "detail": "Token issuance, middleware verification, and JWKS fetching logic."
    },
    {
      "field": "Token Lifecycle Policy",
      "detail": "Target TTLs for access/refresh tokens, logout behavior, and key rotation cadence."
    },
    {
      "field": "Issuer & Audience Values",
      "detail": "Expected iss URL and service-specific aud identifiers."
    },
    {
      "field": "Storage & Transport",
      "detail": "How clients store and send tokens (HttpOnly cookies vs. Authorization header)."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Eliminate Algorithm Confusion and Weak Keys",
      "actions": [
        "Explicitly specify algorithms: ['EdDSA'] or ['RS256'] in the verifier, rejecting 'none' and unexpected HS256 fallbacks.",
        "If HS256 is required, enforce a minimum 256-bit (32-byte) cryptographically random secret stored in a secrets manager."
      ]
    },
    {
      "stepTitle": "Harden Header and JWKS Handling",
      "actions": [
        "Ignore or strictly allowlist jku, x5u, and embedded jwk headers so attackers cannot point verification to an external key server.",
        "Fetch JWKS only from a pinned HTTPS issuer URL with caching, rate-limiting, and kid allowlisting."
      ]
    },
    {
      "stepTitle": "Enforce Mandatory Claim Validation",
      "actions": [
        "Require and verify exp, iss, and aud on every protected endpoint with clockTolerance <= 30 seconds.",
        "Ensure tokens do not carry sensitive PII or secrets in the payload, as JWT payloads are Base64URL-encoded, not encrypted."
      ]
    },
    {
      "stepTitle": "Implement Refresh Token Rotation and Revocation",
      "actions": [
        "Issue opaque or signed refresh tokens stored hashed server-side; rotate on every use and revoke the entire family on reuse detection.",
        "Support immediate revocation on logout, password reset, or role downgrade via JTI blocklist or token-version counter."
      ]
    },
    {
      "stepTitle": "Verify Rejection of Malformed and Tampered Tokens",
      "actions": [
        "Add unit tests for alg=none, expired tokens, wrong audience, wrong issuer, tampered signature, and reused refresh tokens.",
        "Confirm error responses return generic 401 Unauthorized without leaking signature or key details."
      ]
    }
  ],
  "rules": [
    "Access Token TTL: <= 15 minutes for user sessions; <= 5 minutes for high-privilege admin or M2M tokens.",
    "Symmetric Key Strength: |secret| >= 32 bytes (256 bits) for HS256; >= 64 bytes for HS512.",
    "Clock Skew Limit: Maximum 30 seconds leeway on exp and nbf checks."
  ],
  "pitfalls": [
    "Calling jwt.decode() instead of jwt.verify(), accepting unsigned or forged tokens.",
    "Using the same JWT secret across staging and production or across unrelated microservices without aud checks.",
    "Storing JWTs in localStorage on apps vulnerable to XSS instead of HttpOnly, Secure, SameSite cookies."
  ],
  "checklist": [
    "Hardened JWT verification middleware with pinned algorithms and mandatory iss/aud/exp checks.",
    "Pinned JWKS fetcher with safe key rotation and caching.",
    "Refresh-token rotation and revocation mechanism (JTI blocklist or user token_version).",
    "Negative test suite verifying rejection of alg=none, key confusion, expired, and cross-audience tokens."
  ]
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
