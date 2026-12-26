from __future__ import annotations

from typing import Any

from .analyzer import analyze_ceremony, analyze_policy, expected_rp_id_hash


def adversarial_witnesses() -> list[dict[str, Any]]:
    """Return deterministic adversarial witness cases.

    Each case is a (policy, ceremony, expected_rule_ids) tuple-like dict that
    proves the oracle catches a real WebAuthn/passkey trust-boundary break.
    """
    base_policy: dict[str, Any] = {
        "rp_id": "example.com",
        "origins": ["https://login.example.com"],
        "user_verification": "required",
        "min_challenge_bytes": 32,
        "timeout_ms": 60000,
        "allowed_algorithms": ["ES256", "EdDSA"],
        "attestation": "none",
        "allow_synced_passkeys": False,
        "resident_key": "required",
    }
    good_challenge = "QW5faW52YWxpZF9jaGFsbGVuZ2VfMzJieXRlc19taW4"
    good = {
        "expected_type": "webauthn.get",
        "type": "webauthn.get",
        "expected_challenge": good_challenge,
        "challenge": good_challenge,
        "origin": "https://login.example.com",
        "cross_origin": False,
        "up": True,
        "uv": True,
        "backup_eligible": False,
        "backup_state": False,
        "rp_id_hash": expected_rp_id_hash("example.com"),
        "sign_count": 7,
    }

    cases: list[dict[str, Any]] = []

    def add(name: str, policy: dict[str, Any], ceremony: dict[str, Any], expect: list[str]) -> None:
        cases.append({"name": name, "policy": policy, "ceremony": ceremony, "expect": expect})

    bad_policy = dict(base_policy)
    bad_policy["rp_id"] = ""
    bad_policy["origins"] = ["http://evil.example.com", "https://*.example.com"]
    bad_policy["user_verification"] = "preferred"
    bad_policy["min_challenge_bytes"] = 8
    bad_policy["timeout_ms"] = 10
    bad_policy["allowed_algorithms"] = ["RS1"]
    bad_policy.pop("attestation")
    bad_policy.pop("allow_synced_passkeys")
    bad_policy.pop("resident_key")
    add(
        "policy-broad-insecure",
        bad_policy,
        good,
        ["RP001", "RP004", "RP006", "RP007", "RP008", "RP009", "RP011", "RP012", "RP013", "RP014"],
    )

    add(
        "origin-mismatch",
        base_policy,
        {**good, "origin": "https://evil.com"},
        ["CER003"],
    )
    add(
        "challenge-mismatch",
        base_policy,
        {**good, "challenge": "attacker-challenge"},
        ["CER002"],
    )
    add(
        "type-confusion",
        base_policy,
        {**good, "type": "webauthn.create"},
        ["CER001"],
    )
    add(
        "uv-missing",
        base_policy,
        {**good, "uv": False},
        ["CER006"],
    )
    add(
        "up-missing",
        base_policy,
        {**good, "up": False},
        ["CER007"],
    )
    add(
        "cross-origin",
        base_policy,
        {**good, "cross_origin": True},
        ["CER005"],
    )
    add(
        "synced-passkey-forbidden",
        base_policy,
        {**good, "backup_eligible": True, "backup_state": True},
        ["CER008"],
    )
    add(
        "rpidhash-mismatch",
        base_policy,
        {**good, "rp_id_hash": "00" * 32},
        ["CER011"],
    )
    add(
        "origin-not-bound-to-rpid",
        {
            "rp_id": "example.com",
            "origins": ["https://notexample.com"],
            "user_verification": "required",
            "min_challenge_bytes": 16,
            "timeout_ms": 60000,
            "allowed_algorithms": ["ES256"],
            "attestation": "none",
            "allow_synced_passkeys": True,
            "resident_key": "preferred",
        },
        {**good, "origin": "https://notexample.com"},
        ["RP005", "CER004"],
    )
    return cases


def run_witnesses() -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    passed = 0
    for case in adversarial_witnesses():
        policy_report = analyze_policy(case["policy"], name=case["name"])
        ceremony_report = analyze_ceremony(case["policy"], case["ceremony"], name=case["name"])
        got = sorted({f.rule_id for f in (policy_report.findings + ceremony_report.findings)})
        expect = sorted(set(case["expect"]))
        missing = [r for r in expect if r not in got]
        ok = len(missing) == 0
        if ok:
            passed += 1
        results.append(
            {
                "name": case["name"],
                "ok": ok,
                "expected": expect,
                "got": got,
                "missing": missing,
                "finding_count": len(policy_report.findings) + len(ceremony_report.findings),
            }
        )
    return {
        "ok": passed == len(results),
        "total": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "results": results,
    }
