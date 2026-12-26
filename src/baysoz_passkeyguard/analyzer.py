from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import urlparse

from .models import AuditReport, Finding
from .rules import RULES, WEAK_ALGORITHMS

_HOST_RE = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")
_LOCALHOST = {"localhost", "127.0.0.1", "::1"}


def _f(rule_id: str, location: str, message: str, evidence: dict[str, Any] | None = None) -> Finding:
    r = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=r["severity"],
        title=r["title"],
        message=message,
        location=location,
        evidence=evidence or {},
        remediation=r["remediation"],
    )


def _is_ip(host: str) -> bool:
    if host in {"127.0.0.1", "::1"}:
        return True
    return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host))


def _valid_rp_id(rp_id: str) -> bool:
    if not rp_id or rp_id != rp_id.strip():
        return False
    if "://" in rp_id or "/" in rp_id or ":" in rp_id or "*" in rp_id:
        return False
    host = rp_id.lower()
    if host in _LOCALHOST:
        return True
    return bool(_HOST_RE.match(host)) and not _is_ip(host)


def _origin_host(origin: str) -> str | None:
    try:
        p = urlparse(origin)
    except ValueError:
        return None
    if not p.scheme or not p.hostname:
        return None
    return p.hostname.lower()


def _origin_ok(origin: str) -> tuple[bool, str]:
    if "*" in origin:
        return False, "wildcard"
    try:
        p = urlparse(origin)
    except ValueError:
        return False, "unparseable"
    if not p.scheme or not p.hostname:
        return False, "missing scheme/host"
    if p.username or p.password:
        return False, "userinfo not allowed"
    if p.path not in ("", "/") or p.params or p.query or p.fragment:
        return False, "origin must not include path/query/fragment"
    host = p.hostname.lower()
    if p.scheme == "https":
        return True, "ok"
    if p.scheme == "http" and host in _LOCALHOST:
        return True, "localhost-dev"
    return False, f"insecure scheme {p.scheme!r}"


def _host_matches_rp_id(host: str, rp_id: str) -> bool:
    h = host.lower().rstrip(".")
    r = rp_id.lower().rstrip(".")
    return h == r or h.endswith("." + r)


def expected_rp_id_hash(rp_id: str) -> str:
    return hashlib.sha256(rp_id.lower().encode("utf-8")).hexdigest()


def analyze_policy(policy: dict[str, Any], name: str = "policy") -> AuditReport:
    report = AuditReport(target=name, mode="policy")
    rp_id = policy.get("rp_id")
    origins = policy.get("origins")

    if not isinstance(rp_id, str) or not rp_id.strip():
        report.findings.append(_f("RP001", f"{name}.rp_id", "rp_id is missing or empty"))
    else:
        if not _valid_rp_id(rp_id):
            report.findings.append(
                _f("RP002", f"{name}.rp_id", f"rp_id {rp_id!r} is not a valid host-only RP ID", {"rp_id": rp_id})
            )

    if not isinstance(origins, list) or not origins:
        report.findings.append(_f("RP003", f"{name}.origins", "origins allowlist is missing or empty"))
    else:
        for i, origin in enumerate(origins):
            loc = f"{name}.origins[{i}]"
            if not isinstance(origin, str) or not origin.strip():
                report.findings.append(_f("RP004", loc, "origin is empty", {"origin": origin}))
                continue
            ok, reason = _origin_ok(origin)
            if not ok:
                rule = "RP006" if reason == "wildcard" else "RP004"
                report.findings.append(_f(rule, loc, f"origin {origin!r} rejected: {reason}", {"origin": origin}))
                continue
            if isinstance(rp_id, str) and _valid_rp_id(rp_id):
                host = _origin_host(origin)
                if host and not _host_matches_rp_id(host, rp_id):
                    report.findings.append(
                        _f(
                            "RP005",
                            loc,
                            f"origin host {host!r} is not bound to rp_id {rp_id!r}",
                            {"origin": origin, "rp_id": rp_id},
                        )
                    )

    uv = policy.get("user_verification")
    if uv != "required":
        report.findings.append(
            _f(
                "RP007",
                f"{name}.user_verification",
                f"user_verification is {uv!r}, expected 'required'",
                {"user_verification": uv},
            )
        )

    min_chal = policy.get("min_challenge_bytes", 16)
    if not isinstance(min_chal, int) or min_chal < 16:
        report.findings.append(
            _f(
                "RP008",
                f"{name}.min_challenge_bytes",
                f"min_challenge_bytes is {min_chal!r}; minimum is 16",
                {"min_challenge_bytes": min_chal},
            )
        )

    timeout = policy.get("timeout_ms")
    if timeout is None or not isinstance(timeout, int) or not (30000 <= timeout <= 600000):
        report.findings.append(
            _f(
                "RP009",
                f"{name}.timeout_ms",
                f"timeout_ms is {timeout!r}; expected 30000..600000",
                {"timeout_ms": timeout},
            )
        )

    allowed_algs = policy.get("allowed_algorithms")
    if not isinstance(allowed_algs, list) or not allowed_algs:
        report.findings.append(_f("RP010", f"{name}.allowed_algorithms", "allowed_algorithms is missing or empty"))
    else:
        weak = [a for a in allowed_algs if a in WEAK_ALGORITHMS]
        if weak:
            report.findings.append(
                _f(
                    "RP011",
                    f"{name}.allowed_algorithms",
                    f"weak/legacy algorithms allowed: {weak!r}",
                    {"weak_algorithms": weak},
                )
            )

    attestation = policy.get("attestation")
    if attestation is None:
        report.findings.append(
            _f("RP012", f"{name}.attestation", "attestation policy is not explicitly set")
        )

    if "allow_synced_passkeys" not in policy:
        report.findings.append(
            _f("RP013", f"{name}.allow_synced_passkeys", "allow_synced_passkeys is not explicitly set")
        )

    if "resident_key" not in policy and "discoverable_credential" not in policy:
        report.findings.append(
            _f(
                "RP014",
                f"{name}.resident_key",
                "resident_key/discoverable_credential policy is not explicitly set",
            )
        )

    return report


def _get(d: dict[str, Any], *keys: str) -> Any:
    for k in keys:
        if k in d:
            return d[k]
    return None


def analyze_ceremony(
    policy: dict[str, Any],
    ceremony: dict[str, Any],
    name: str = "ceremony",
) -> AuditReport:
    report = AuditReport(target=name, mode="ceremony")
    rp_id = str(policy.get("rp_id") or "")
    origins = policy.get("origins") if isinstance(policy.get("origins"), list) else []
    origin_set = {o for o in origins if isinstance(o, str)}

    expected_type = ceremony.get("expected_type")
    actual_type = _get(ceremony, "type", "ceremony_type")
    if expected_type and actual_type and actual_type != expected_type:
        report.findings.append(
            _f(
                "CER001",
                f"{name}.type",
                f"ceremony type {actual_type!r} does not match expected {expected_type!r}",
                {"expected": expected_type, "actual": actual_type},
            )
        )
    elif expected_type and not actual_type:
        report.findings.append(
            _f("CER001", f"{name}.type", "ceremony type missing", {"expected": expected_type})
        )

    expected_chal = ceremony.get("expected_challenge")
    actual_chal = _get(ceremony, "challenge")
    if expected_chal is not None:
        if actual_chal is None:
            report.findings.append(
                _f("CER002", f"{name}.challenge", "challenge missing", {"expected": expected_chal})
            )
        elif actual_chal != expected_chal:
            report.findings.append(
                _f(
                    "CER002",
                    f"{name}.challenge",
                    "challenge mismatch",
                    {"expected": expected_chal, "actual": actual_chal},
                )
            )

    origin = _get(ceremony, "origin")
    if origin is None:
        report.findings.append(_f("CER003", f"{name}.origin", "origin missing from ceremony"))
    else:
        ok, reason = _origin_ok(str(origin))
        if not ok:
            report.findings.append(
                _f("CER003", f"{name}.origin", f"origin {origin!r} invalid: {reason}", {"origin": origin})
            )
        elif origin not in origin_set:
            report.findings.append(
                _f(
                    "CER003",
                    f"{name}.origin",
                    f"origin {origin!r} not in allowlist",
                    {"origin": origin, "allowlist": sorted(origin_set)},
                )
            )
        else:
            host = _origin_host(str(origin))
            if host and rp_id and _valid_rp_id(rp_id) and not _host_matches_rp_id(host, rp_id):
                report.findings.append(
                    _f(
                        "CER004",
                        f"{name}.origin",
                        f"origin host {host!r} not bound to rp_id {rp_id!r}",
                        {"origin": origin, "rp_id": rp_id},
                    )
                )

    cross_origin = bool(_get(ceremony, "cross_origin", "crossOrigin"))
    allow_cross = bool(policy.get("allow_cross_origin"))
    if cross_origin and not allow_cross:
        report.findings.append(
            _f(
                "CER005",
                f"{name}.cross_origin",
                "crossOrigin ceremony observed but policy disallows it",
                {"cross_origin": cross_origin},
            )
        )

    uv_required = policy.get("user_verification") == "required"
    uv = _get(ceremony, "uv", "user_verified")
    if uv_required and uv is not True:
        report.findings.append(
            _f(
                "CER006",
                f"{name}.uv",
                f"user verification flag is {uv!r} but policy requires UV",
                {"uv": uv},
            )
        )

    up = _get(ceremony, "up", "user_present")
    if up is not True:
        report.findings.append(
            _f("CER007", f"{name}.up", f"user presence flag is {up!r}; UP must be true", {"up": up})
        )

    allow_synced = policy.get("allow_synced_passkeys")
    backup_eligible = _get(ceremony, "backup_eligible", "be")
    if allow_synced is False and backup_eligible is True:
        report.findings.append(
            _f(
                "CER008",
                f"{name}.backup_eligible",
                "backup-eligible/synced passkey used but policy forbids synced passkeys",
                {"backup_eligible": backup_eligible, "allow_synced_passkeys": allow_synced},
            )
        )

    backup_state = _get(ceremony, "backup_state", "bs")
    if backup_eligible is True and backup_state is False:
        report.findings.append(
            _f(
                "CER009",
                f"{name}.backup_state",
                "credential marked backup-eligible but backup_state is false",
                {"backup_eligible": backup_eligible, "backup_state": backup_state},
            )
        )

    attestation = _get(ceremony, "attestation")
    if policy.get("attestation") in (None, "none") and attestation not in (None, "none"):
        report.findings.append(
            _f(
                "CER010",
                f"{name}.attestation",
                f"unsolicited attestation payload {attestation!r} observed",
                {"attestation": attestation},
            )
        )

    rp_hash = _get(ceremony, "rp_id_hash")
    if isinstance(rp_hash, str) and rp_id and _valid_rp_id(rp_id):
        expected = expected_rp_id_hash(rp_id)
        if rp_hash.lower() != expected:
            report.findings.append(
                _f(
                    "CER011",
                    f"{name}.rp_id_hash",
                    "rpIdHash does not match expected RP ID hash",
                    {"expected": expected, "actual": rp_hash.lower()},
                )
            )

    sign_count = _get(ceremony, "sign_count")
    if isinstance(sign_count, int) and sign_count == 0 and backup_eligible is False:
        report.findings.append(
            _f(
                "CER012",
                f"{name}.sign_count",
                "device-bound authenticator reports sign_count=0; verify clone-detection expectations",
                {"sign_count": sign_count, "backup_eligible": backup_eligible},
            )
        )

    return report


def merge_reports(*reports: AuditReport) -> AuditReport:
    if not reports:
        return AuditReport(target="empty", mode="merged")
    target = reports[0].target
    mode = "merged"
    merged = AuditReport(target=target, mode=mode)
    for r in reports:
        merged.findings.extend(r.findings)
    return merged
