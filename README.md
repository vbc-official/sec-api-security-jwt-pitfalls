# Fixing JWT Signing, Expiration, Audience, and Revocation Pitfalls (Khắc phục lỗi ký, hết hạn, Audience và thu hồi JWT)

> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-api-security-jwt-pitfalls` | **License:** MIT

- **EN:** Audits and hardens JSON Web Token (JWT) implementations against algorithm confusion, missing claim validation, secret weakness, token leakage, and lack of revocation.
- **VI:** **Khắc phục lỗi ký, hết hạn, Audience và thu hồi JWT** - Kiểm toán và gia cố triển khai JSON Web Token (JWT) chống nhầm lẫn thuật toán, thiếu kiểm tra claim, khóa bí mật yếu, rò rỉ token và thiếu cơ chế thu hồi.

---

## 1. Overview & Core Capabilities / Tổng quan & Chức năng

This bilingual SEO skill equips AI agents and practitioners with a complete, repeatable execution workflow for **Fixing JWT Signing, Expiration, Audience, and Revocation Pitfalls** (**Khắc phục lỗi ký, hết hạn, Audience và thu hồi JWT**):
1. **Input Schema Enforcement / Kiểm tra đầu vào:** Validates 4 required input fields before execution begins.
2. **Structured 5-Step Workflow / Quy trình 5 bước chuẩn:** Guides execution from discovery and standards checks through final deliverable generation.
3. **Guardrails & Quality Gate / Kiểm soát chất lượng:** Enforces domain rules, highlights common failure modes, and provides a 4-item verification checklist.

## 2. When to Use & Sample Prompts / Khi nào sử dụng & Câu lệnh mẫu

- Implementing or reviewing JWT-based authentication, OAuth2/OIDC token verification, or service-to-service bearer tokens.
- Migrating from symmetric HS256 shared secrets to asymmetric RS256/EdDSA with JWKS rotation.
- Resolving security findings related to long-lived tokens, logout bypass, or unverified JWT headers.

**Sample Prompts (EN / VI):**
- *"Use `sec-api-security-jwt-pitfalls` to execute Fixing JWT Signing, Expiration, Audience, and Revocation Pitfalls for my current project."*
- *"Áp dụng skill `sec-api-security-jwt-pitfalls` (Khắc phục lỗi ký, hết hạn, Audience và thu hồi JWT) cho dự án hiện tại và xuất checklist nghiệm thu."*
- *"Generate the required input template and verification checklist for Fixing JWT Signing, Expiration, Audience, and Revocation Pitfalls."*

## 3. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn

- Pin the expected signing algorithm explicitly in verification options; never derive the verification algorithm from the untrusted JWT header.
- Always validate iss (issuer), aud (audience), exp (expiration), and nbf (not before) claims with minimal clock skew.
- Keep access tokens short-lived (5-15 minutes) and pair them with rotating, revocable refresh tokens or a JTI revocation list.

## 4. Required Inputs / Dữ liệu đầu vào

| Input Field | Requirement & Format |
| :--- | :--- |
| **JWT Signing & Verification Code** | Token issuance, middleware verification, and JWKS fetching logic. |
| **Token Lifecycle Policy** | Target TTLs for access/refresh tokens, logout behavior, and key rotation cadence. |
| **Issuer & Audience Values** | Expected iss URL and service-specific aud identifiers. |
| **Storage & Transport** | How clients store and send tokens (HttpOnly cookies vs. Authorization header). |

**Sample JSON Payload (`input.json`):**
```json
{
  "JWT Signing & Verification Code": "<Token issuance, middleware verification, and JWK>",
  "Token Lifecycle Policy": "<Target TTLs for access/refresh tokens, logout be>",
  "Issuer & Audience Values": "<Expected iss URL and service-specific aud identi>",
  "Storage & Transport": "<How clients store and send tokens (HttpOnly cook>"
}
```

## 5. Step-by-Step Workflow / Quy trình thực hiện từng bước

### Step 1: Eliminate Algorithm Confusion and Weak Keys
  - Explicitly specify algorithms: ['EdDSA'] or ['RS256'] in the verifier, rejecting 'none' and unexpected HS256 fallbacks.
  - If HS256 is required, enforce a minimum 256-bit (32-byte) cryptographically random secret stored in a secrets manager.

### Step 2: Harden Header and JWKS Handling
  - Ignore or strictly allowlist jku, x5u, and embedded jwk headers so attackers cannot point verification to an external key server.
  - Fetch JWKS only from a pinned HTTPS issuer URL with caching, rate-limiting, and kid allowlisting.

### Step 3: Enforce Mandatory Claim Validation
  - Require and verify exp, iss, and aud on every protected endpoint with clockTolerance <= 30 seconds.
  - Ensure tokens do not carry sensitive PII or secrets in the payload, as JWT payloads are Base64URL-encoded, not encrypted.

### Step 4: Implement Refresh Token Rotation and Revocation
  - Issue opaque or signed refresh tokens stored hashed server-side; rotate on every use and revoke the entire family on reuse detection.
  - Support immediate revocation on logout, password reset, or role downgrade via JTI blocklist or token-version counter.

### Step 5: Verify Rejection of Malformed and Tampered Tokens
  - Add unit tests for alg=none, expired tokens, wrong audience, wrong issuer, tampered signature, and reused refresh tokens.
  - Confirm error responses return generic 401 Unauthorized without leaking signature or key details.

## 6. Rules, Formulas & Guardrails / Quy tắc & Định mức kiểm soát

- Access Token TTL: <= 15 minutes for user sessions; <= 5 minutes for high-privilege admin or M2M tokens.
- Symmetric Key Strength: |secret| >= 32 bytes (256 bits) for HS256; >= 64 bytes for HS512.
- Clock Skew Limit: Maximum 30 seconds leeway on exp and nbf checks.

## 7. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu

### Common Pitfalls to Avoid
- [!] Calling jwt.decode() instead of jwt.verify(), accepting unsigned or forged tokens.
- [!] Using the same JWT secret across staging and production or across unrelated microservices without aud checks.
- [!] Storing JWTs in localStorage on apps vulnerable to XSS instead of HttpOnly, Secure, SameSite cookies.

### Verification Checklist
- [ ] Hardened JWT verification middleware with pinned algorithms and mandatory iss/aud/exp checks.
- [ ] Pinned JWKS fetcher with safe key rotation and caching.
- [ ] Refresh-token rotation and revocation mechanism (JTI blocklist or user token_version).
- [ ] Negative test suite verifying rejection of alg=none, key confusion, expired, and cross-audience tokens.

## 8. Installation & Repository Layout / Hướng dẫn Cài đặt & Cấu trúc Kho

### Quick Install / Cài đặt nhanh
```bash
git clone https://github.com/vbc-official/sec-api-security-jwt-pitfalls.git
```

- **Antigravity Plugin:** Copy this repository into `%USERPROFILE%\.gemini\config\plugins\sec-api-security-jwt-pitfalls` (Windows) or `~/.gemini/config/plugins/sec-api-security-jwt-pitfalls` (macOS/Linux).
- **Standalone Skill (Antigravity / Claude Code / Codex / Cursor / Gemini CLI):** Copy `skills/sec-api-security-jwt-pitfalls/` into `.agents/skills/sec-api-security-jwt-pitfalls` or `.claude/skills/sec-api-security-jwt-pitfalls`.

### Repository Layout / Cấu trúc tệp
```text
sec-api-security-jwt-pitfalls/
├── SKILL.md                              # Bilingual EN/VI agent instruction specification
├── skills/sec-api-security-jwt-pitfalls/SKILL.md         # Plugin-compatible skill path
├── plugin.json                           # Antigravity plugin manifest
├── README.md                             # Bilingual EN/VI user & SEO guide
└── assets/icon.svg
```

## License / Giấy phép

MIT License - Copyright (c) 2026 Vietnam Enterprise Community Development Co., Ltd. (VBC).
