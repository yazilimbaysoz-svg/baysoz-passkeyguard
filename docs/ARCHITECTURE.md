# Architecture — baysoz-passkeyguard

**Baysöz Labs** (`baysozlabs@proton.me`)

## Overview

`baysoz-passkeyguard` is an offline conformance oracle for WebAuthn/passkey relying party (RP) policy and ceremony metadata. It is deliberately dependency-free (Python stdlib only) so it can run in CI, air-gapped review environments, and red-team kits.

## Modules

```
src/baysoz_passkeyguard/
  __init__.py      # version/attribution
  __main__.py      # python -m entry
  cli.py           # argparse CLI (audit/witness/init)
  models.py        # Finding + AuditReport data model
  rules.py         # rule catalog (IDs, severities, remediation)
  analyzer.py      # policy + ceremony evaluation engine
  witnesses.py     # deterministic adversarial witness pack
  sarif.py         # SARIF 2.1.0 emitter
```

## Data flow

1. **Input**: JSON policy file, optional ceremony JSON file.
2. **Policy analysis** (`analyze_policy`):
   - Validates RP ID shape (host-only, no scheme/port/wildcard).
   - Validates origin allowlist (HTTPS required, localhost dev exception, no wildcards, no path/query/userinfo).
   - Checks RP ID / origin host binding.
   - Enforces UV=required, min challenge bytes >= 16, safe timeout window.
   - Checks algorithm allowlist and blocks weak/legacy algorithms.
   - Checks explicit attestation / synced-passkey / resident-key policy.
3. **Ceremony analysis** (`analyze_ceremony`):
   - Confirms ceremony type matches expected type.
   - Confirms challenge equality to server-issued challenge.
   - Confirms origin is in allowlist and bound to RP ID.
   - Enforces UP/UV flags per policy.
   - Enforces cross-origin policy.
   - Enforces synced-passkey (backupEligible) policy.
   - Optionally checks rpIdHash (SHA-256 of RP ID) when provided.
   - Flags anomalous signCount for device-bound credentials.
4. **Reporting**: Findings aggregated into `AuditReport` with deterministic counts and exit status.
5. **Output**: text (human), JSON (machine), or SARIF 2.1.0 (CI code scanning).

## Rule model

Each rule has a stable ID (`RPxxx` for policy, `CERxxx` for ceremony), severity, title, and remediation. Severities map to SARIF levels (`critical/high -> error`, `medium -> warning`, `low/info -> note`). The report is failing (`exit 2`) when any critical/high/medium finding exists.

## Trust boundaries

- The tool treats inputs as untrusted JSON. Parsing errors are reported as clean CLI errors.
- No network access. No shelling out. No eval/exec.
- The oracle validates metadata/policy; it does **not** verify cryptographic signatures or attestation chains (that requires the RP's private verification context).

## Witness pack

`witnesses.py` contains deterministic adversarial cases that pair a policy+ceremony with expected rule IDs. The `witness` command runs them and fails if any expected rule is not detected. This acts as a live regression oracle for the detection engine itself.

## Extensibility

- Add rules by extending `rules.py` and emitting a `Finding` in `analyzer.py`.
- Add witness cases in `witnesses.py`.
- Keep rule IDs stable; add new IDs rather than repurposing old ones.
