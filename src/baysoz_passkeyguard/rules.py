from __future__ import annotations

RULES: dict[str, dict[str, str]] = {
    "RP001": {
        "severity": "critical",
        "title": "Missing relying party ID",
        "remediation": "Set rp_id to the registrable domain suffix serving the ceremony (e.g. example.com).",
    },
    "RP002": {
        "severity": "high",
        "title": "Invalid relying party ID format",
        "remediation": "Use a host-only registrable domain (no scheme, port, path, wildcard, or IP literal).",
    },
    "RP003": {
        "severity": "critical",
        "title": "Missing allowed origins",
        "remediation": "Declare an explicit allowlist of HTTPS origins that may complete WebAuthn ceremonies.",
    },
    "RP004": {
        "severity": "critical",
        "title": "Insecure or malformed origin",
        "remediation": "Allow only https:// origins (http://localhost is acceptable for local development only).",
    },
    "RP005": {
        "severity": "high",
        "title": "Origin not bound to relying party ID",
        "remediation": "Ensure every allowed origin hostname equals rp_id or is a subdomain of rp_id.",
    },
    "RP006": {
        "severity": "critical",
        "title": "Wildcard or overly broad origin",
        "remediation": "Remove wildcard origins; pin exact HTTPS origins.",
    },
    "RP007": {
        "severity": "high",
        "title": "User verification not required",
        "remediation": "Set user_verification to 'required' for phishing-resistant authentication.",
    },
    "RP008": {
        "severity": "high",
        "title": "Weak challenge length",
        "remediation": "Generate at least 16 bytes (128 bits) of cryptographic randomness for challenges.",
    },
    "RP009": {
        "severity": "medium",
        "title": "Unsafe ceremony timeout",
        "remediation": "Set timeout_ms between 30000 and 600000 milliseconds.",
    },
    "RP010": {
        "severity": "medium",
        "title": "No algorithm allowlist",
        "remediation": "Pin allowed_algorithms to vetted COSE algorithms (e.g. ES256, EdDSA, RS256).",
    },
    "RP011": {
        "severity": "high",
        "title": "Weak or legacy algorithm allowed",
        "remediation": "Remove RS1/none/weak algorithms; prefer ES256 (-7) and EdDSA (-8).",
    },
    "RP012": {
        "severity": "medium",
        "title": "Attestation conveys no authenticator provenance",
        "remediation": "Use 'direct'/'enterprise' attestation when device provenance matters; document 'none'.",
    },
    "RP013": {
        "severity": "medium",
        "title": "Synced passkeys allowed without explicit policy",
        "remediation": "Set allow_synced_passkeys explicitly; forbid backup-eligible keys when device-bound required.",
    },
    "RP014": {
        "severity": "low",
        "title": "Discoverable credential policy ambiguous",
        "remediation": "Set resident_key/discoverable_credential policy explicitly (required/preferred/discouraged).",
    },
    "CER001": {
        "severity": "critical",
        "title": "Ceremony type mismatch",
        "remediation": "Reject clientDataJSON.type values that do not match the expected ceremony.",
    },
    "CER002": {
        "severity": "critical",
        "title": "Challenge mismatch",
        "remediation": "Reject ceremonies whose challenge does not match the server-issued challenge.",
    },
    "CER003": {
        "severity": "critical",
        "title": "Origin mismatch",
        "remediation": "Reject ceremonies whose origin is not exactly in the allowed origin allowlist.",
    },
    "CER004": {
        "severity": "high",
        "title": "Origin not bound to relying party ID",
        "remediation": "Reject origins whose hostname is not equal to or a subdomain of rp_id.",
    },
    "CER005": {
        "severity": "high",
        "title": "Cross-origin ceremony not allowed",
        "remediation": "Reject crossOrigin=true unless the RP explicitly allows framed/related-origin flows.",
    },
    "CER006": {
        "severity": "critical",
        "title": "User verification flag missing",
        "remediation": "Require UV=true in authenticatorData when policy requires user verification.",
    },
    "CER007": {
        "severity": "critical",
        "title": "User presence flag missing",
        "remediation": "Reject authenticatorData with UP=false; user presence is mandatory.",
    },
    "CER008": {
        "severity": "high",
        "title": "Synced passkey violates policy",
        "remediation": "Reject backup-eligible credentials when policy requires device-bound passkeys.",
    },
    "CER009": {
        "severity": "medium",
        "title": "Backup state inconsistent with passkey policy",
        "remediation": "Ensure backup-state handling matches your recovery and device-binding policy.",
    },
    "CER010": {
        "severity": "medium",
        "title": "Unexpected attestation payload",
        "remediation": "When attestation is not requested, avoid storing or trusting unsolicited attestation data.",
    },
    "CER011": {
        "severity": "critical",
        "title": "RP ID hash mismatch",
        "remediation": "Reject authenticatorData when rpIdHash does not match the expected RP ID SHA-256.",
    },
    "CER012": {
        "severity": "low",
        "title": "Sign counter anomaly",
        "remediation": "Investigate zero/non-advancing signCount for device-bound authenticators as clone signal.",
    },
}

WEAK_ALGORITHMS = {
    "RS1",
    "RSASSA-PKCS1-v1_5-SHA1",
    -65535,
    "NONE",
    "none",
}
RECOMMENDED_ALGORITHMS = {"ES256", "EdDSA", "RS256", "PS256", -7, -8, -257, -37}
