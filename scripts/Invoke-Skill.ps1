<#
.SYNOPSIS
PowerShell runner for standalone skill repository sec-api-security-jwt-pitfalls.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal', 'Playbook')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/sec-api-security-jwt-pitfalls'
)

$ErrorActionPreference = 'Stop'
$SkillId = '155'
$SkillSlug = 'sec-api-security-jwt-pitfalls'
$RepoUrl = 'https://github.com/vbc-official/sec-api-security-jwt-pitfalls.git'

$RequiredInputs = @(
    @{ Field = 'JWT Signing & Verification Code'; Detail = 'Token issuance, middleware verification, and JWKS fetching logic.' },
    @{ Field = 'Token Lifecycle Policy'; Detail = 'Target TTLs for access/refresh tokens, logout behavior, and key rotation cadence.' },
    @{ Field = 'Issuer & Audience Values'; Detail = 'Expected iss URL and service-specific aud identifiers.' },
    @{ Field = 'Storage & Transport'; Detail = 'How clients store and send tokens (HttpOnly cookies vs. Authorization header).' }
)
$Checklist = @(
    'Hardened JWT verification middleware with pinned algorithms and mandatory iss/aud/exp checks.',
    'Pinned JWKS fetcher with safe key rotation and caching.',
    'Refresh-token rotation and revocation mechanism (JTI blocklist or user token_version).',
    'Negative test suite verifying rejection of alg=none, key confusion, expired, and cross-audience tokens.'
)

$WorkflowSteps = @(
    @{ Step = 'Eliminate Algorithm Confusion and Weak Keys'; Actions = @('Explicitly specify algorithms: [''EdDSA''] or [''RS256''] in the verifier, rejecting ''none'' and unexpected HS256 fallbacks.', 'If HS256 is required, enforce a minimum 256-bit (32-byte) cryptographically random secret stored in a secrets manager.') },
    @{ Step = 'Harden Header and JWKS Handling'; Actions = @('Ignore or strictly allowlist jku, x5u, and embedded jwk headers so attackers cannot point verification to an external key server.', 'Fetch JWKS only from a pinned HTTPS issuer URL with caching, rate-limiting, and kid allowlisting.') },
    @{ Step = 'Enforce Mandatory Claim Validation'; Actions = @('Require and verify exp, iss, and aud on every protected endpoint with clockTolerance <= 30 seconds.', 'Ensure tokens do not carry sensitive PII or secrets in the payload, as JWT payloads are Base64URL-encoded, not encrypted.') },
    @{ Step = 'Implement Refresh Token Rotation and Revocation'; Actions = @('Issue opaque or signed refresh tokens stored hashed server-side; rotate on every use and revoke the entire family on reuse detection.', 'Support immediate revocation on logout, password reset, or role downgrade via JTI blocklist or token-version counter.') },
    @{ Step = 'Verify Rejection of Malformed and Tampered Tokens'; Actions = @('Add unit tests for alg=none, expired tokens, wrong audience, wrong issuer, tampered signature, and reused refresh tokens.', 'Confirm error responses return generic 401 Unauthorized without leaking signature or key details.') }
)
$Rules = @(
    'Access Token TTL: <= 15 minutes for user sessions; <= 5 minutes for high-privilege admin or M2M tokens.',
    'Symmetric Key Strength: |secret| >= 32 bytes (256 bits) for HS256; >= 64 bytes for HS512.',
    'Clock Skew Limit: Maximum 30 seconds leeway on exp and nbf checks.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Fixing JWT Signing, Expiration, Audience, and Revocation Pitfalls'
            Category = 'Cybersecurity & AppSec'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Playbook' {
        Write-Output "Playbook for $SkillSlug ($SkillId)"
        for ($i = 0; $i -lt $WorkflowSteps.Count; $i++) {
            Write-Output ("{0}. {1}" -f ($i + 1), $WorkflowSteps[$i].Step)
            foreach ($act in $WorkflowSteps[$i].Actions) { Write-Output "   - $act" }
        }
        Write-Output "Rules:"
        foreach ($r in $Rules) { Write-Output "  * $r" }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}
