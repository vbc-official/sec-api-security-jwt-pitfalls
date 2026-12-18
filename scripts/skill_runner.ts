import fs from "node:fs";
import path from "node:path";

export interface SkillInputSpec {
  field: string;
  detail: string;
}

export interface WorkflowStepSpec {
  stepTitle: string;
  actions: string[];
}

export interface SkillSpecification {
  id: string;
  slug: string;
  title: string;
  description: string;
  category: string;
  language: string;
  inputsRequired: SkillInputSpec[];
  workflowSteps: WorkflowStepSpec[];
  rules: string[];
  pitfalls: string[];
  checklist: string[];
}

export interface ValidationSummary {
  slug: string;
  ready: boolean;
  readinessPercent: number;
  presentFields: string[];
  missingFields: string[];
}

export const SKILL_SPEC: SkillSpecification = {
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

export function createInputTemplate(): Record<string, string> {
  const template: Record<string, string> = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    template[item.field] = "";
  }
  return template;
}

export function validateSkillInput(payload: Record<string, unknown>): ValidationSummary {
  const presentFields: string[] = [];
  const missingFields: string[] = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const raw = payload[item.field];
    const hasValue = raw !== undefined && raw !== null && String(raw).trim().length > 0;
    if (hasValue) presentFields.push(item.field);
    else missingFields.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const readinessPercent = total > 0 ? Math.round((presentFields.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missingFields.length === 0, readinessPercent, presentFields, missingFields };
}

function runCli(): void {
  const args = process.argv.slice(2);
  if (args.includes("--checklist")) {
    console.log(SKILL_SPEC.checklist.map((item, idx) => `${idx + 1}. [ ] ${item}`).join("\n"));
    return;
  }
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const outPath = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(outPath, JSON.stringify(createInputTemplate(), null, 2) + "\n", "utf8");
    console.log("Wrote template:", outPath);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")) as Record<string, unknown>;
    const result = validateSkillInput(parsed);
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    inputs: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (process.argv[1] && process.argv[1].endsWith("skill_runner.ts")) {
  runCli();
}
