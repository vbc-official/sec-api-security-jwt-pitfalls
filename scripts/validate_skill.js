#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");

const SKILL_SPEC = {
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
};

function buildTemplate() {
  const tpl = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    tpl[item.field] = "";
  }
  return tpl;
}

function validateInput(payload) {
  const present = [];
  const missing = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const val = payload[item.field];
    if (val === undefined || val === null || String(val).trim() === "") missing.push(item.field);
    else present.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const score = total > 0 ? Math.round((present.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missing.length === 0, readinessPercent: score, presentFields: present, missingFields: missing };
}

function main() {
  const args = process.argv.slice(2);
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const target = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(target, JSON.stringify(buildTemplate(), null, 2) + "\n", "utf8");
    console.log("Created template:", target);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const result = validateInput(JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")));
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  if (args.includes("--checklist")) {
    SKILL_SPEC.checklist.forEach((item, i) => console.log(`${i + 1}. [ ] ${item}`));
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    requiredFields: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (require.main === module) {
  main();
}

module.exports = { SKILL_SPEC, buildTemplate, validateInput };
