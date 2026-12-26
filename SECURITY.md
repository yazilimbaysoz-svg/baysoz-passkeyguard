# Security Policy — baysoz-passkeyguard

**Baysöz Labs** (`baysozlabs@proton.me`)

## Scope

`baysoz-passkeyguard` is an offline static/oracle tool. It reads JSON files provided by the user and emits findings. It does not make network requests, does not execute untrusted code, and does not require credentials.

## Threat model

| Threat | Mitigation |
|---|---|
| Malicious JSON input | `json.loads` only; no eval/exec/yaml unsafe load; errors handled cleanly. |
| Path traversal / arbitrary write | Output path is only used when explicitly passed via `--out`; no implicit writes. |
| Command injection | No subprocess/shell calls in library code. |
| Secret leakage | Tool does not handle secrets; no logging of environment. |
| ReDoS | Regexes are anchored and simple (host validation). |
| Supply-chain risk | Zero runtime dependencies; stdlib only. Dev tools (pytest/ruff/semgrep) are pinned by CI workflow majors. |

## Reporting a vulnerability

Report security issues privately to **Baysöz Labs** at `baysozlabs@proton.me`.
Please include reproduction steps, affected version, and impact assessment.

## Supported versions

| Version | Supported |
|---:|:---:|
| 0.1.x | yes |

## Secure use notes

- This tool audits *policy and ceremony metadata*. It does not replace cryptographic WebAuthn signature verification, attestation trust-root validation, or nonce/session storage in your RP.
- Treat a PASS as "no known policy/metadata footguns detected by current rules", not as a full WebAuthn security proof.
- Run in CI with SARIF upload to make regressions visible.
