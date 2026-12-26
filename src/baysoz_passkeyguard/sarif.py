from __future__ import annotations

from typing import Any

from . import __version__
from .models import AuditReport
from .rules import RULES

_SEVERITY_TO_SARIF = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def to_sarif(report: AuditReport) -> dict[str, Any]:
    rules_seen: list[str] = []
    for f in report.findings:
        if f.rule_id not in rules_seen:
            rules_seen.append(f.rule_id)

    rule_defs = []
    for rid in rules_seen:
        meta = RULES.get(rid, {"severity": "medium", "title": rid, "remediation": ""})
        rule_defs.append(
            {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": meta["title"]},
                "fullDescription": {"text": meta["title"]},
                "help": {"text": meta.get("remediation", "")},
                "defaultConfiguration": {"level": _SEVERITY_TO_SARIF.get(meta["severity"], "warning")},
                "properties": {"security-severity": meta["severity"]},
            }
        )

    results = []
    for f in report.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SEVERITY_TO_SARIF.get(f.severity, "warning"),
                "message": {"text": f"{f.title}: {f.message}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": report.target},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [{"name": f.location, "kind": "object"}],
                    }
                ],
                "properties": {
                    "severity": f.severity,
                    "remediation": f.remediation,
                    "evidence": f.evidence,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-passkeyguard",
                        "version": __version__,
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-passkeyguard",
                        "organization": "Baysöz Labs",
                        "rules": rule_defs,
                    }
                },
                "invocations": [{"executionSuccessful": True}],
                "results": results,
            }
        ],
    }
