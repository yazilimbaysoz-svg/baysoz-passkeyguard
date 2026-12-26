# Changelog

All notable changes to **baysoz-passkeyguard** by **Baysöz Labs** (`baysozlabs@proton.me`) are documented here.

## [0.1.0] - 2026-04-04

### Added
- Initial release of `baysoz-passkeyguard`.
- RP policy rules: RP001-RP014 (RP ID, origin allowlist, origin binding, UV, challenge strength, timeout, algorithm allowlist, weak algorithms, attestation, synced-passkey policy, resident-key policy).
- Ceremony rules: CER001-CER012 (type, challenge, origin, RP binding, cross-origin, UV, UP, synced passkey, backup-state, unsolicited attestation, rpIdHash, signCount anomaly).
- CLI commands: `audit`, `witness`, `init`.
- Output formats: text, JSON, SARIF 2.1.0.
- Deterministic adversarial witness pack.
- Pytest suite, Ruff config, Semgrep-friendly codebase, GitHub Actions CI.
