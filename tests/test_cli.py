import json
import subprocess
import sys
from pathlib import Path

from baysoz_passkeyguard.analyzer import expected_rp_id_hash


def run(*args: str, cwd: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "baysoz_passkeyguard", *args],
        text=True,
        capture_output=True,
        cwd=cwd,
        check=False,
    )


def test_version():
    r = run("--version")
    assert r.returncode == 0
    assert "Baysöz Labs" in r.stdout
    assert "baysozlabs@proton.me" in r.stdout


def test_help():
    r = run("--help")
    assert r.returncode == 0
    assert "Baysöz Labs" in r.stdout
    assert "audit" in r.stdout


def test_witness_json():
    r = run("witness", "--format", "json")
    assert r.returncode == 0
    data = json.loads(r.stdout)
    assert data["ok"] is True
    assert data["failed"] == 0


def test_audit_good_policy(tmp_path: Path):
    policy = {
        "rp_id": "example.com",
        "origins": ["https://login.example.com"],
        "user_verification": "required",
        "min_challenge_bytes": 32,
        "timeout_ms": 60000,
        "allowed_algorithms": ["ES256"],
        "attestation": "none",
        "allow_synced_passkeys": False,
        "resident_key": "required",
    }
    p = tmp_path / "policy.json"
    p.write_text(json.dumps(policy), encoding="utf-8")
    r = run("audit", "--policy", str(p), "--format", "json")
    assert r.returncode == 0
    data = json.loads(r.stdout)
    assert data["ok"] is True


def test_audit_bad_policy_fails(tmp_path: Path):
    p = tmp_path / "policy.json"
    p.write_text(json.dumps({"rp_id": "", "origins": [], "user_verification": "preferred"}), encoding="utf-8")
    r = run("audit", "--policy", str(p), "--format", "json")
    assert r.returncode == 2
    data = json.loads(r.stdout)
    assert data["ok"] is False
    assert data["counts"]["critical"] >= 1


def test_audit_ceremony_sarif(tmp_path: Path):
    policy = {
        "rp_id": "example.com",
        "origins": ["https://login.example.com"],
        "user_verification": "required",
        "min_challenge_bytes": 32,
        "timeout_ms": 60000,
        "allowed_algorithms": ["ES256"],
        "attestation": "none",
        "allow_synced_passkeys": False,
        "resident_key": "required",
    }
    ceremony = {
        "expected_type": "webauthn.get",
        "type": "webauthn.get",
        "expected_challenge": "abc",
        "challenge": "wrong",
        "origin": "https://evil.com",
        "cross_origin": False,
        "up": True,
        "uv": True,
        "backup_eligible": False,
        "backup_state": False,
        "rp_id_hash": expected_rp_id_hash("example.com"),
        "sign_count": 1,
    }
    pp = tmp_path / "p.json"
    cp = tmp_path / "c.json"
    pp.write_text(json.dumps(policy), encoding="utf-8")
    cp.write_text(json.dumps(ceremony), encoding="utf-8")
    r = run("audit", "--policy", str(pp), "--ceremony", str(cp), "--format", "sarif")
    assert r.returncode == 2
    data = json.loads(r.stdout)
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["tool"]["driver"]["name"] == "baysoz-passkeyguard"
    rule_ids = {res["ruleId"] for res in data["runs"][0]["results"]}
    assert "CER002" in rule_ids
    assert "CER003" in rule_ids


def test_init_outputs_template():
    r = run("init")
    assert r.returncode == 0
    data = json.loads(r.stdout)
    assert "policy" in data
    assert "ceremony" in data
