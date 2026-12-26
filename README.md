# baysoz-passkeyguard

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-passkeyguard/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-passkeyguard/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-3776AB.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-0f766e.svg)](docs/ARCHITECTURE.md)
[![Baysöz Labs](https://img.shields.io/badge/made%20by-Bays%C3%B6z%20Labs-111827.svg)](mailto:baysozlabs@proton.me)

Offline **WebAuthn/passkey RP policy and ceremony conformance oracle** with adversarial witnesses and SARIF CI gates.

Built by **Baysöz Labs** — `baysozlabs@proton.me` — for red-team and AppSec workflows where "we enabled passkeys" is not the same as "our passkey trust boundary is correct".

## Why

Passkey deployments fail in boring but exploitable ways: origin allowlists drift, RP ID binding is loose, UV is downgraded to `preferred`, challenges are weak/reused, cross-origin ceremonies slip through, or synced-passkey policy is never enforced. Most WebAuthn libraries help you *implement* ceremonies; `baysoz-passkeyguard` helps you *audit* the policy and ceremony metadata you actually accept.

## Features

- **RP policy audit** — RP ID format, HTTPS origin allowlist, origin-to-RP binding, UV requirement, challenge strength, timeout window, algorithm allowlist, weak-algorithm blocking, attestation/synced-passkey/resident-key policy checks.
- **Ceremony audit** — type/confusion check, challenge equality, origin allowlist/binding, cross-origin policy, UP/UV enforcement, backup-eligible/state policy, RP ID hash match, sign-count anomaly signal.
- **Adversarial witness pack** — deterministic cases that prove the oracle catches real trust-boundary breaks.
- **CI outputs** — human text, JSON, and SARIF 2.1.0.
- **Zero runtime deps** — Python 3.13+ stdlib only. No network. No browser. No LLM.

## Install

```bash
git clone https://github.com/yazilimbaysoz-svg/baysoz-passkeyguard.git
cd baysoz-passkeyguard
uv venv
uv pip install -e .
```

## Quick start

Generate a template:

```bash
baysoz-passkeyguard init --out sample.json
```

Audit a policy:

```bash
baysoz-passkeyguard audit --policy policy.json --format text
```

Audit a policy + ceremony and emit SARIF:

```bash
baysoz-passkeyguard audit --policy policy.json --ceremony ceremony.json --format sarif --out passkeyguard.sarif
```

Run the built-in adversarial witness pack:

```bash
baysoz-passkeyguard witness --format json
```

## Real CLI output

```text
$ baysoz-passkeyguard --version
baysoz-passkeyguard 0.1.0 — Baysöz Labs <baysozlabs@proton.me>

$ baysoz-passkeyguard audit --policy examples/bad-policy.json --format text
baysoz-passkeyguard 0.1.0 — Baysöz Labs <baysozlabs@proton.me>
target: examples/bad-policy.json
mode:   policy
status: FAIL
findings: critical=3 high=3 medium=3 low=1 info=0
- [CRITICAL] RP001 examples/bad-policy.json.rp_id: rp_id is missing or empty
  remediation: Set rp_id to the registrable domain suffix serving the ceremony (e.g. example.com).
- [CRITICAL] RP004 examples/bad-policy.json.origins[0]: origin 'http://evil.example.com' rejected: insecure scheme 'http'
  remediation: Allow only https:// origins (http://localhost is acceptable for local development only).
- [CRITICAL] RP006 examples/bad-policy.json.origins[1]: origin 'https://*.example.com' rejected: wildcard
  remediation: Remove wildcard origins; pin exact HTTPS origins.
- [HIGH] RP007 examples/bad-policy.json.user_verification: user_verification is 'preferred', expected 'required'
  remediation: Set user_verification to 'required' for phishing-resistant authentication.
- [HIGH] RP008 examples/bad-policy.json.min_challenge_bytes: min_challenge_bytes is 8; minimum is 16
  remediation: Generate at least 16 bytes (128 bits) of cryptographic randomness for challenges.
- [MEDIUM] RP009 examples/bad-policy.json.timeout_ms: timeout_ms is 10; expected 30000..600000
  remediation: Set timeout_ms between 30000 and 600000 milliseconds.
- [HIGH] RP011 examples/bad-policy.json.allowed_algorithms: weak/legacy algorithms allowed: ['RS1']
  remediation: Remove RS1/none/weak algorithms; prefer ES256 (-7) and EdDSA (-8).
- [MEDIUM] RP012 examples/bad-policy.json.attestation: attestation policy is not explicitly set
  remediation: Use 'direct'/'enterprise' attestation when device provenance matters; document 'none'.
- [MEDIUM] RP013 examples/bad-policy.json.allow_synced_passkeys: allow_synced_passkeys is not explicitly set
  remediation: Set allow_synced_passkeys explicitly; forbid backup-eligible keys when device-bound required.
- [LOW] RP014 examples/bad-policy.json.resident_key: resident_key/discoverable_credential policy is not explicitly set
  remediation: Set resident_key/discoverable_credential policy explicitly (required/preferred/discouraged).

$ baysoz-passkeyguard witness --format text
baysoz-passkeyguard 0.1.0 — Baysöz Labs <baysozlabs@proton.me>
witnesses: 10/10 passed
- [PASS] policy-broad-insecure expected=['RP001', 'RP004', 'RP006', 'RP007', 'RP008', 'RP009', 'RP011', 'RP012', 'RP013', 'RP014']
- [PASS] origin-mismatch expected=['CER003']
- [PASS] challenge-mismatch expected=['CER002']
- [PASS] type-confusion expected=['CER001']
- [PASS] uv-missing expected=['CER006']
- [PASS] up-missing expected=['CER007']
- [PASS] cross-origin expected=['CER005']
- [PASS] synced-passkey-forbidden expected=['CER008']
- [PASS] rpidhash-mismatch expected=['CER011']
- [PASS] origin-not-bound-to-rpid expected=['CER004', 'RP005']
```

## Policy schema (JSON)

```json
{
  "rp_id": "example.com",
  "origins": ["https://login.example.com"],
  "user_verification": "required",
  "min_challenge_bytes": 32,
  "timeout_ms": 60000,
  "allowed_algorithms": ["ES256", "EdDSA"],
  "attestation": "none",
  "allow_synced_passkeys": false,
  "resident_key": "required"
}
```

## Ceremony schema (JSON)

```json
{
  "expected_type": "webauthn.get",
  "type": "webauthn.get",
  "expected_challenge": "BASE64URL_CHALLENGE_FROM_SERVER",
  "challenge": "BASE64URL_CHALLENGE_FROM_SERVER",
  "origin": "https://login.example.com",
  "cross_origin": false,
  "up": true,
  "uv": true,
  "backup_eligible": false,
  "backup_state": false,
  "rp_id_hash": "<sha256-hex-of-rp_id>",
  "sign_count": 1
}
```

## Rule IDs

| ID | Severity | Meaning |
|---|---|---|
| RP001-RP006 | critical/high | RP ID/origin allowlist/binding failures |
| RP007-RP011 | high/medium | UV/challenge/timeout/algorithm weaknesses |
| RP012-RP014 | medium/low | explicit policy gaps |
| CER001-CER004 | critical/high | type/challenge/origin trust-boundary breaks |
| CER005-CER011 | critical/high/medium | cross-origin, UP/UV, synced-passkey, rpIdHash failures |
| CER012 | low | sign-counter anomaly signal |

## Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

```mermaid
flowchart LR
  A[policy.json] --> C[Policy Analyzer]
  B[ceremony.json] --> D[Ceremony Analyzer]
  C --> E[AuditReport]
  D --> E
  E --> F[text]
  E --> G[json]
  E --> H[SARIF 2.1.0]
  W[Adversarial Witness Pack] --> C
  W --> D
```

## Security notes

- Offline only; no network calls.
- No runtime dependencies.
- Audits metadata/policy trust boundaries; does **not** replace WebAuthn signature/attestation cryptographic verification.
- See [SECURITY.md](SECURITY.md).

## Development

```bash
uv venv
uv pip install -e .
uv pip install pytest ruff
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uv run --with semgrep semgrep --config p/default --error .
```

## License

MIT — Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>.
