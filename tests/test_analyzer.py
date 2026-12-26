from baysoz_passkeyguard.analyzer import analyze_ceremony, analyze_policy, expected_rp_id_hash


def base_policy():
    return {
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


def base_ceremony():
    return {
        "expected_type": "webauthn.get",
        "type": "webauthn.get",
        "expected_challenge": "c1",
        "challenge": "c1",
        "origin": "https://login.example.com",
        "cross_origin": False,
        "up": True,
        "uv": True,
        "backup_eligible": False,
        "backup_state": False,
        "rp_id_hash": expected_rp_id_hash("example.com"),
        "sign_count": 2,
    }


def ids(report):
    return {f.rule_id for f in report.findings}


def test_good_policy_passes():
    r = analyze_policy(base_policy())
    assert r.ok
    assert r.findings == []


def test_good_ceremony_passes():
    r = analyze_ceremony(base_policy(), base_ceremony())
    assert r.ok
    assert r.findings == []


def test_missing_rp_id():
    p = base_policy()
    p["rp_id"] = ""
    assert "RP001" in ids(analyze_policy(p))


def test_bad_rp_id_format():
    p = base_policy()
    p["rp_id"] = "https://example.com/login"
    assert "RP002" in ids(analyze_policy(p))


def test_missing_origins():
    p = base_policy()
    p["origins"] = []
    assert "RP003" in ids(analyze_policy(p))


def test_wildcard_origin():
    p = base_policy()
    p["origins"] = ["https://*.example.com"]
    assert "RP006" in ids(analyze_policy(p))


def test_http_origin_rejected():
    p = base_policy()
    p["origins"] = ["http://login.example.com"]
    assert "RP004" in ids(analyze_policy(p))


def test_origin_not_bound_to_rp():
    p = base_policy()
    p["origins"] = ["https://evil.com"]
    assert "RP005" in ids(analyze_policy(p))


def test_uv_not_required():
    p = base_policy()
    p["user_verification"] = "preferred"
    assert "RP007" in ids(analyze_policy(p))


def test_weak_challenge():
    p = base_policy()
    p["min_challenge_bytes"] = 8
    assert "RP008" in ids(analyze_policy(p))


def test_bad_timeout():
    p = base_policy()
    p["timeout_ms"] = 5
    assert "RP009" in ids(analyze_policy(p))


def test_missing_alg_allowlist():
    p = base_policy()
    p["allowed_algorithms"] = []
    assert "RP010" in ids(analyze_policy(p))


def test_weak_algorithm():
    p = base_policy()
    p["allowed_algorithms"] = ["RS1"]
    assert "RP011" in ids(analyze_policy(p))


def test_ceremony_type_mismatch():
    c = base_ceremony()
    c["type"] = "webauthn.create"
    assert "CER001" in ids(analyze_ceremony(base_policy(), c))


def test_challenge_mismatch():
    c = base_ceremony()
    c["challenge"] = "evil"
    assert "CER002" in ids(analyze_ceremony(base_policy(), c))


def test_origin_mismatch():
    c = base_ceremony()
    c["origin"] = "https://evil.com"
    assert "CER003" in ids(analyze_ceremony(base_policy(), c))


def test_cross_origin_rejected():
    c = base_ceremony()
    c["cross_origin"] = True
    assert "CER005" in ids(analyze_ceremony(base_policy(), c))


def test_uv_missing():
    c = base_ceremony()
    c["uv"] = False
    assert "CER006" in ids(analyze_ceremony(base_policy(), c))


def test_up_missing():
    c = base_ceremony()
    c["up"] = False
    assert "CER007" in ids(analyze_ceremony(base_policy(), c))


def test_synced_passkey_forbidden():
    c = base_ceremony()
    c["backup_eligible"] = True
    c["backup_state"] = True
    assert "CER008" in ids(analyze_ceremony(base_policy(), c))


def test_rpidhash_mismatch():
    c = base_ceremony()
    c["rp_id_hash"] = "00" * 32
    assert "CER011" in ids(analyze_ceremony(base_policy(), c))


def test_localhost_dev_origin_allowed():
    p = base_policy()
    p["rp_id"] = "localhost"
    p["origins"] = ["http://localhost:3000"]
    # port in origin is not allowed by our strict parser (origin must not include port in netloc? urlparse keeps it)
    # but we treat origin as scheme://host[:port] - urlparse handles hostname; our check rejects path/query only
    # http://localhost:3000 has hostname localhost so it should be accepted by scheme rule
    r = analyze_policy(p)
    assert "RP004" not in ids(r)
