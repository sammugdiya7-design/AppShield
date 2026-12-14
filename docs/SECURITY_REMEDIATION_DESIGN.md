# AppShield Security Remediation Design — `FND-SYS-E-01` & `FND-SYS-D-01`

**Status:** Defensive Architecture Design (Part 1 — Task 7)  
**Scope:** Architectural remediation design for the two unresolved client-side trust findings identified in System F (`SYSTEM_F_INDEPENDENT_SECURITY_AUDIT.md`) and retained in System G.  
**Core Principle:** Client-only checks running on user-controlled Android devices cannot provide absolute trust or prevent a sufficiently capable attacker from patching the binary. Strong authorization requires an external trusted verifier.

---

## 1. Findings Addressed

### `FND-SYS-E-01` — Client-Embedded Public Key & Verifier Replacement Bypass
- **Root Cause:** Offline ECDSA P-256 license verification (`AppShieldLicenseVerifier`) embeds the public verification key and expected signing-certificate SHA-256 inside the protected APK. An attacker who decompiles/re-signs the APK can replace the embedded public key, replace the expected certificate hash, or patch the verifier branch to return valid, bypassing offline licensing.
- **Why Client-Only Fixes Cannot Close It:** Any key, hash, or verification branch shipped inside the APK is under the physical control of the adversary.

### `FND-SYS-D-01` — Recoverable Client-Embedded XOR-Split HMAC Shares
- **Root Cause:** System D runtime integrity manifest authentication splits an HMAC-SHA256 key across XOR shares embedded in DEX (`AppShieldRuntimeDefense`). A static/dynamic reverse engineer can recover both shares from DEX/memory and recompute valid HMACs over a modified integrity manifest.
- **Why Client-Only Fixes Cannot Close It:** Symmetric keys or key shares embedded in client bytecode can always be extracted and reconstructed by an attacker with APK access.

---

## 2. Target Defensive Architecture

To move from **tamper-evident offline detection** to **cryptographically enforceable entitlement**, AppShield's optional server-authorization interface (`appshield/server_auth.py` / `ServerAuthorizationConfig`) should be backed by an external trusted authorization service with the following layered design:

### 2.1 External Trusted Authorization & Server-Side Entitlement Enforcement
1. **Challenge-Response Session:**
   - The app requests a short-lived cryptographic nonce (`challenge`) from the authorization server over TLS 1.3 (optionally certificate-pinned where operationally safe).
   - The client signs/binds the nonce with its license identifier, package name, and platform attestation token.
2. **Server-Side Entitlement Decision:**
   - The server evaluates license status, expiry, revocation list, feature entitlements, and rate/anomaly limits **on the server**.
   - Sensitive business logic, premium content, or API keys are gated on the server behind the verified session token rather than granted by a client-side boolean.
3. **Authenticated Server Responses:**
   - Server responses are signed with a server-held asymmetric private key (never shipped in the APK) and include `nonce`, `issued_at`, `expires_at`, `package_name`, `entitlements`, and `revocation_epoch`.
   - Client verifies the response signature and freshness window before caching short-lived local state.

### 2.2 Standard Platform Attestation Integration (Android)
- **Play Integrity API (or Hardware-Backed Key Attestation):**
  - Instead of trusting self-reported client hashes (`FND-SYS-D-01`) or client-embedded public keys (`FND-SYS-E-01`), the client requests a standard **Play Integrity** verdict bound to the server-issued `nonce`.
  - The authorization server decrypts/verifies the Play Integrity token with Google's servers and enforces:
    - `appRecognitionVerdict == PLAY_RECOGNIZED` (or configured expected signing cert digest)
    - `deviceRecognitionVerdict` meets policy (e.g., `MEETS_DEVICE_INTEGRITY`)
    - Exact `packageName` and `certificateSha256Digest` match
- **Scope Boundary:** Play Integrity is **not** currently implemented in AppShield 0.1.0; this document defines the integration contract. Actual implementation requires Play Integrity SDK dependencies, Google Cloud project credentials, and live device/Play Console testing.

### 2.3 Preserving Optional Offline Operation & Offline-Mode Limitations
- **Explicit Opt-In:** Server authorization remains disabled by default (`server_auth.enabled: false`) so offline-first builds and air-gapped workflows continue to function without network calls.
- **Offline Grace Window (Optional):** When server authorization is enabled with `allow_offline_grace`:
  - The client may honor a previously server-signed, short-lived entitlement lease (`expires_at`) while offline.
  - **Explicit Limitation:** During offline grace, client clock manipulation and binary patching remain possible; high-value actions must require fresh online server verification.
- **No Silent Fallback on Failure:** If `fail_closed: true` (recommended for server-backed entitlements) and the server is unreachable, returns an invalid signature, or reports revocation/tampering, protected features must be denied (`DENIED` / `UNAVAILABLE`), never silently granted.

### 2.4 Privacy & Credential Management
- **Zero Automatic Telemetry:** Protected apps and AppShield CLI must never upload APKs, source code, R8 mappings, private keys, or PII.
- **Minimal Payload:** Authorization requests send only `package_name`, `version_code`, `license_id`, `nonce`, and the platform attestation token—no hardware serials, IMEI, or user identifiers.
- **Key Separation:**
  - License-signing and server-response private keys live exclusively in server HSM/KMS.
  - Only public verification keys reside in the APK.
  - Key rotation is supported via `key_id` (`kid`) headers.

### 2.5 Fail-Safe Authorization & Runtime Defense Hardening (`FND-SYS-D-01`)
- **Deprecate Security-by-Obscurity Claims for XOR Shares:** Document XOR-split HMAC shares strictly as an obfuscated consistency check against casual static tampering, not as a cryptographic trust anchor.
- **Remote Manifest / Digest Verification:** When external authorization is active, compare runtime-computed APK/native `.so` digests and `PackageManager` signing certificate digests against server-known release manifests, rather than relying solely on a client-bundled manifest.
- **Non-Destructive Failure Handling:** On `TAMPER_DETECTED` or `INVALID_LICENSE`, emit structured `SecurityDecision` telemetry (if opted in) and deny licensed capabilities cleanly without corrupting user data or crashing abruptly.

---

## 3. Required Defensive Validation Before Closing `FND-SYS-E-01` / `FND-SYS-D-01`

1. **Server Contract & Signature Tests:** Verify expired nonces, replayed tokens, wrong `package_name`, wrong signing cert digest, and revoked `license_id` are rejected by both server and client.
2. **Adversarial Repackaging Repeat (System F):** Re-run the `FND-SYS-E-01` public-key replacement + re-signing attack against a server-authorized build; confirm the external server rejects the re-signed APK's attestation/certificate identity (`ATTACK_BLOCKED` at server boundary).
3. **Offline / Outage Fail-Closed Tests:** Verify `fail_closed` denies access when unreachable, and `offline_grace` rejects expired or tampered cached leases.
4. **No Accidental Leakage:** Verify no private keys, mapping files, or unredacted secrets appear in network payloads or logs.
