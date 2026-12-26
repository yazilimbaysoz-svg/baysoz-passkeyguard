# Market Research — baysoz-passkeyguard

**Baysöz Labs** (`baysozlabs@proton.me`) — 2026-04 ecosystem scan for `appsec-redteam`.

## Problem statement

Passkeys/WebAuthn are widely marketed as "phishing-proof MFA", but real deployments still fail at the trust boundary:

- **Origin/RP-ID binding errors**: RP accepts a credential assertion for the wrong origin or a hostname not bound to the configured RP ID (subdomain confusion, multi-tenant host mistakes, localhost/dev leakage).
- **Challenge misuse**: missing or non-random challenges, or ceremonies that do not bind server-issued challenge -> clientDataJSON -> signature verification path (replay / session fixation risk).
- **UV/UP downgrade**: `userVerification` left as `preferred/discouraged` for high-risk flows, or verifiers that accept `uv=false` when policy requires it.
- **Cross-origin & iframe confusion**: `crossOrigin` flows accepted without explicit policy, enabling embedded/related-origin abuse in complex identity frontends.
- **Synced-passkey policy drift**: enterprises require device-bound credentials for privileged actions but do not enforce `backupEligible`/backup-state constraints.
- **Attestation & algorithm footguns**: legacy algorithms (RS1) or ambiguous attestation handling sneak into config.

These are not exotic crypto breaks; they are *configuration and ceremony validation* bugs that show up in real bug bounty / red-team reports and are easy to regress in CI.

## Existing landscape (live GitHub scan)

Queried 2026-04 via `gh search`:

- `Corsy` (s0md3v, ~1.5k stars, Python) — CORS misconfiguration scanner; strong niche, but only covers CORS. No WebAuthn/passkey coverage.
- `CORStest` (RUB-NDS, ~424 stars) — CORS scanner, academic.
- `CorsOne`/`CORS-X`/others — small CORS scanners; crowded micro-niche.
- `webauthn-audit` (Liam-G, 2 stars, Python) — closest adjacent project. Small, early, limited rule depth and no deterministic adversarial witness pack / SARIF-first CI gate positioning. Signals demand but not saturation.
- Major WebAuthn libraries (`python-fido2`, SimpleWebAuthn, Duo libs) focus on *implementing* ceremonies, not red-team policy/oracle auditing.
- No widely adopted offline "WebAuthn RP policy + ceremony conformance oracle" with deterministic adversarial witnesses and SARIF CI gates.

Search signals also show recurring JWT algorithm-confusion/security issue noise in the ecosystem (`gh search issues "JWT algorithm confusion"` surfaces active security hardening discussions), indicating appetite for small, deterministic auth-boundary oracles.

## Why this is needed (2026-2027)

- Passkeys are moving from optional to default (consumer + enterprise SSO). Migration produces hybrid stacks and policy regressions.
- Red teams need a fast, offline way to validate RP configuration snapshots and captured ceremony metadata without running browsers or live services.
- CI needs a deterministic gate: "did this PR weaken passkey policy?" with SARIF for code-scanning UX.
- Existing tools are either full implementation libraries (not auditors) or generic web scanners (no WebAuthn semantics).

## Product decision

Build **baysoz-passkeyguard**: an offline, zero-network WebAuthn/passkey RP policy and ceremony conformance oracle.

Core value:
- Audits RP policy JSON (rpId, origins, UV, challenge policy, algorithms, attestation, synced-passkey policy).
- Audits ceremony JSON (clientData-like fields + authenticator flags/rpIdHash) against policy.
- Emits text/JSON/SARIF 2.1.0 for CI.
- Ships deterministic adversarial witness pack proving detection of real trust-boundary breaks.
- Runs locally, no cloud, no LLM, no heavy services, pure Python 3.13+ stdlib.

## Non-goals

- Not a browser automation tool.
- Not a full WebAuthn server implementation.
- Not a replacement for cryptographic signature verification (it audits policy/metadata trust boundaries; signature verification belongs in the RP implementation).

## Differentiation

| Dimension | WebAuthn libs | webauthn-audit (2★) | baysoz-passkeyguard |
|---|---:|---:|---:|
| Offline policy/ceremony oracle | no | partial | yes |
| Deterministic adversarial witness pack | no | no | yes |
| SARIF 2.1.0 CI gate | no | partial | yes |
| Red-team rule IDs + remediation | n/a | limited | yes |
| Zero deps / stdlib only | varies | no | yes |
| CI-ready exit codes | n/a | partial | yes |

Baysöz Labs positions this as a small, sharp AppSec/Red-Team CI oracle in the same family as its other deterministic conformance gates.
