# Plan — baysoz-passkeyguard

**Baysöz Labs** (`baysozlabs@proton.me`)

## Goal

Ship a production-grade, offline WebAuthn/passkey RP policy and ceremony conformance oracle with deterministic adversarial witnesses and SARIF CI gates.

## Delivered slices

- [x] Market scan and niche selection (WebAuthn/passkey trust-boundary oracle).
- [x] Stable rule catalog (RP001-RP014, CER001-CER012).
- [x] Policy analyzer: RP ID, origins, UV, challenge, timeout, algorithms, attestation, synced-passkey, resident-key policy.
- [x] Ceremony analyzer: type, challenge, origin, RP-ID binding, cross-origin, UP/UV, backup eligibility/state, rpIdHash, signCount.
- [x] SARIF 2.1.0 output.
- [x] Adversarial witness pack with expected-rule assertions.
- [x] CLI: `audit`, `witness`, `init`, `--version/--help`.
- [x] Tests (analyzer, CLI, witnesses, SARIF).
- [x] CI workflow (pytest + ruff + semgrep + live witness run).
- [x] Docs: MARKET_RESEARCH, ARCHITECTURE, SECURITY, CHANGELOG, README.

## Future (non-blocking)

- Parse real WebAuthn `clientDataJSON`/authenticatorData CBOR blobs for deeper offline forensics.
- Add RP policy diff mode (`compare old.json new.json`) for PR gates.
- Add JSON schema export for policy format.
- Add optional passkey-metadata-informed AAGUID policy checks (offline catalog).
