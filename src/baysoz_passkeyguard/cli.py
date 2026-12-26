from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __author__, __email__, __version__
from .analyzer import analyze_ceremony, analyze_policy, merge_reports
from .models import AuditReport
from .sarif import to_sarif
from .witnesses import run_witnesses

BANNER = f"baysoz-passkeyguard {__version__} — {__author__} <{__email__}>"


def _load_json(path: str) -> dict[str, Any]:
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError as e:
        raise SystemExit(f"error: file not found: {p}") from e
    except json.JSONDecodeError as e:
        raise SystemExit(f"error: invalid JSON in {p}: {e}") from e
    if not isinstance(data, dict):
        raise SystemExit(f"error: expected JSON object in {p}")
    return data


def _print_text(report: AuditReport) -> None:
    counts = report.counts()
    status = "PASS" if report.ok else "FAIL"
    print(BANNER)
    print(f"target: {report.target}")
    print(f"mode:   {report.mode}")
    print(f"status: {status}")
    print(
        "findings: "
        f"critical={counts['critical']} high={counts['high']} "
        f"medium={counts['medium']} low={counts['low']} info={counts['info']}"
    )
    for f in report.findings:
        print(f"- [{f.severity.upper()}] {f.rule_id} {f.location}: {f.message}")
        if f.remediation:
            print(f"  remediation: {f.remediation}")


def _emit(report: AuditReport, fmt: str, out: str | None) -> int:
    if fmt == "json":
        payload = json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"
    elif fmt == "sarif":
        payload = json.dumps(to_sarif(report), indent=2, ensure_ascii=False) + "\n"
    elif fmt == "text":
        # capture-like print by assembling manually
        _print_text(report)
        return 0 if report.ok else 2
    else:
        raise SystemExit(f"error: unsupported format {fmt!r}")

    if out:
        Path(out).write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)
    return 0 if report.ok else 2


def cmd_audit(args: argparse.Namespace) -> int:
    policy = _load_json(args.policy)
    report = analyze_policy(policy, name=args.policy)
    if args.ceremony:
        ceremony = _load_json(args.ceremony)
        cer_report = analyze_ceremony(policy, ceremony, name=args.ceremony)
        report = merge_reports(report, cer_report)
        report.target = f"{args.policy}+{args.ceremony}"
        report.mode = "policy+ceremony"
    return _emit(report, args.format, args.out)


def cmd_witness(args: argparse.Namespace) -> int:
    data = run_witnesses()
    payload = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if args.format == "text":
        print(BANNER)
        print(f"witnesses: {data['passed']}/{data['total']} passed")
        for r in data["results"]:
            mark = "PASS" if r["ok"] else "FAIL"
            missing = f" missing={r['missing']}" if r["missing"] else ""
            print(f"- [{mark}] {r['name']} expected={r['expected']}{missing}")
    else:
        if args.out:
            Path(args.out).write_text(payload, encoding="utf-8")
        else:
            sys.stdout.write(payload)
    return 0 if data["ok"] else 2


def _sample_policy() -> dict[str, Any]:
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


def _sample_ceremony() -> dict[str, Any]:
    return {
        "expected_type": "webauthn.get",
        "type": "webauthn.get",
        "expected_challenge": "BASE64URL_CHALLENGE_FROM_SERVER",
        "challenge": "BASE64URL_CHALLENGE_FROM_SERVER",
        "origin": "https://login.example.com",
        "cross_origin": False,
        "up": True,
        "uv": True,
        "backup_eligible": False,
        "backup_state": False,
        "rp_id_hash": "<sha256-hex-of-rp_id>",
        "sign_count": 1,
    }


def cmd_init(args: argparse.Namespace) -> int:
    data = {"policy": _sample_policy(), "ceremony": _sample_ceremony()}
    payload = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        Path(args.out).write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="baysoz-passkeyguard",
        description=(
            "Offline WebAuthn/passkey RP policy and ceremony conformance oracle with adversarial "
            "witnesses and SARIF CI gates — by Baysöz Labs <baysozlabs@proton.me>."
        ),
    )
    p.add_argument("--version", action="version", version=BANNER)
    sub = p.add_subparsers(dest="command", required=True)

    audit = sub.add_parser("audit", help="Audit a WebAuthn RP policy and optional ceremony JSON")
    audit.add_argument("--policy", required=True, help="Path to RP policy JSON")
    audit.add_argument("--ceremony", help="Path to ceremony/clientData+authData JSON")
    audit.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    audit.add_argument("--out", help="Write output to file instead of stdout")
    audit.set_defaults(func=cmd_audit)

    witness = sub.add_parser("witness", help="Run built-in adversarial WebAuthn witness pack")
    witness.add_argument("--format", choices=["text", "json"], default="text")
    witness.add_argument("--out", help="Write output to file instead of stdout")
    witness.set_defaults(func=cmd_witness)

    init = sub.add_parser("init", help="Emit a sample policy+ceremony JSON template")
    init.add_argument("--out", help="Write template to file instead of stdout")
    init.set_defaults(func=cmd_init)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
