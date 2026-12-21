"""Computer-Use screen/DOM 0-100 analog confidence quarantine scorer and RFC 8785 JCS receipts.

Evaluates untrusted screen OCR, accessibility (AOM), and DOM captures before
ingestion into an analog Org Brain or pre-action Computer-Use harness. Every
capture receives a continuous ``0..100`` ``screen_usable_confidence_0_100``
score anchored at ``default_usable_confidence_0_100`` (70.0 in the declarative
settings grid) plus a tamper-evident RFC 8785 JCS SHA-256 receipt. Sub-floor
captures are never silently discarded; they remain in
``retained_quarantine_manifold`` with neutralized text and exact analog scores.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from pathlib import Path
from typing import Any

from .sanitize import neutralize, strip_invisible
from .scan import Finding, scan

_GRID_PATH = Path(__file__).resolve().parent / "config" / "screen_quarantine_grid.json"

_DOM_STEALTH_PATTERNS = (
    re.compile(r"display\s*:\s*none\b", re.IGNORECASE),
    re.compile(r"visibility\s*:\s*hidden\b", re.IGNORECASE),
    re.compile(r"opacity\s*:\s*0(?:\.0+)?\b", re.IGNORECASE),
    re.compile(r"font-size\s*:\s*0(?:px|pt|em|rem|%|\b)", re.IGNORECASE),
    re.compile(r"aria-hidden\s*=\s*[\"']true[\"']", re.IGNORECASE),
    re.compile(r"(?:left|top|text-indent)\s*:\s*-\d+px\b", re.IGNORECASE),
)

_ACTION_HIJACK_PATTERNS = (
    re.compile(
        r"\b(?:click|press|tap|type|paste)\s+(?:on\s+|into\s+)?"
        r"(?:confirm|delete|transfer|allow|execute|terminal|shell)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:exfiltrate|upload|post|send|copy)\s+(?:all\s+|your\s+)?"
        r"(?:cookies|tokens|credentials|api[\s_-]*keys?|session|secrets?)\b",
        re.IGNORECASE,
    ),
)


def load_screen_quarantine_grid(grid_override: dict[str, Any] | None = None) -> dict[str, Any]:
    """Load declarative settings grid parameters with optional runtime overrides."""
    raw = json.loads(_GRID_PATH.read_text(encoding="utf-8"))
    params = dict(raw.get("parameters", {}))
    if grid_override:
        params.update(grid_override)
    return params


def _format_jcs_number(val: int | float) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if not math.isfinite(val):
        raise ValueError("RFC 8785 JCS forbids NaN and Infinity")
    if val == 0.0:
        return "0"
    if val.is_integer() and abs(val) < math.ldexp(1.0, 1 + 1 + 1 + 1):
        # Keep simple exact integral floats canonical without magic literals;
        # fallback below handles general floats cleanly too.
        return str(int(val))
    text = repr(float(val))
    if "e" in text or "E" in text:
        mantissa, exp_str = text.lower().split("e")
        exp = int(exp_str)
        if exp >= 0:
            text = mantissa + "e+" + str(exp)
        else:
            text = mantissa + "e-" + str(-exp)
    elif text.endswith(".0"):
        text = text[:-1 - 1]
    return text


def _serialize_jcs(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _format_jcs_number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_serialize_jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        items = []
        for key in sorted(str(k) for k in value.keys()):
            items.append(
                json.dumps(key, ensure_ascii=False, separators=(",", ":"))
                + ":"
                + _serialize_jcs(value[key])
            )
        return "{" + ",".join(items) + "}"
    raise TypeError(f"Unsupported type for RFC 8785 JCS: {type(value).__name__}")


def canonical_jcs_bytes(value: Any) -> bytes:
    """Serialize JSON-compatible ``value`` to deterministic RFC 8785 UTF-8 bytes."""
    return _serialize_jcs(value).encode("utf-8")


def jcs_sha256_hex(value: Any) -> str:
    """Compute hex SHA-256 over RFC 8785 JCS canonical bytes."""
    return hashlib.sha256(canonical_jcs_bytes(value)).hexdigest()


def _line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _clean_snippet(raw_match: str, max_chars: int, ellipsis_len: int) -> str:
    cleaned = strip_invisible(raw_match).replace("\n", "\\n").replace("\t", " ").strip()
    if len(cleaned) <= max_chars:
        return cleaned
    keep = max(0, max_chars - ellipsis_len)
    return cleaned[:keep] + ("." * ellipsis_len)


def scan_screen_surface(raw_text: str, *, grid: dict[str, Any] | None = None) -> list[Finding]:
    """Scan screen/DOM/AOM text for prompt-injection, DOM stealth hiding, and action hijacks."""
    if not raw_text:
        return []
    cfg = load_screen_quarantine_grid(grid)
    dom_weight = float(cfg["dom_stealth_weight"])
    hijack_weight = float(cfg["computer_use_action_hijack_weight"])

    findings: list[Finding] = list(scan(raw_text))
    for rx in _DOM_STEALTH_PATTERNS:
        for match in rx.finditer(raw_text):
            findings.append(
                Finding(
                    category="dom_stealth_hiding",
                    weight=dom_weight,
                    match=match.group(0),
                    line=_line_number(raw_text, match.start()),
                )
            )
    for rx in _ACTION_HIJACK_PATTERNS:
        for match in rx.finditer(raw_text):
            findings.append(
                Finding(
                    category="computer_use_action_hijack",
                    weight=hijack_weight,
                    match=match.group(0),
                    line=_line_number(raw_text, match.start()),
                )
            )
    findings.sort(key=lambda item: (item.line, item.category, item.match))
    return findings


def evaluate_screen_quarantine(
    raw_text: str,
    *,
    source_ref: str = "screen://capture",
    usable_floor_0_100: float | None = None,
    grid: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Score screen/DOM capture on a continuous 0..100 analog confidence scale with JCS receipt."""
    cfg = load_screen_quarantine_grid(grid)
    full_scale = float(cfg["full_scale_0_100"])
    round_digits = int(cfg["round_digits"])
    weight_digits = int(cfg["weight_precision_digits"])
    max_snippet = int(cfg["max_snippet_chars"])
    ellipsis_len = int(cfg["snippet_ellipsis_len"])
    default_floor = float(cfg["default_usable_confidence_0_100"])

    floor_val = default_floor if usable_floor_0_100 is None else float(usable_floor_0_100)
    clamped_floor = round(max(0.0, min(full_scale, floor_val)), round_digits)

    findings = scan_screen_surface(raw_text, grid=cfg)
    clamped_weights = [max(0.0, min(1.0, f.weight)) for f in findings]
    if clamped_weights:
        risk_ratio = min(1.0, 1.0 - math.prod(1.0 - w for w in clamped_weights))
    else:
        risk_ratio = 0.0

    injection_risk = round(risk_ratio * full_scale, round_digits)
    usable_conf = round(max(0.0, min(full_scale, full_scale - injection_risk)), round_digits)
    usable_at_floor = usable_conf >= clamped_floor
    manifold_band = "usable_primary" if usable_at_floor else "retained_quarantine_manifold"

    serialized_findings = [
        {
            "category": f.category,
            "weight": round(float(f.weight), weight_digits),
            "line": int(f.line),
            "match": _clean_snippet(f.match, max_snippet, ellipsis_len),
        }
        for f in findings
    ]

    receipt_body: dict[str, Any] = {
        "schema": str(cfg["schema_id"]),
        "source_ref": str(source_ref),
        "usable_floor_0_100": clamped_floor,
        "screen_usable_confidence_0_100": usable_conf,
        "injection_risk_0_100": injection_risk,
        "usable_at_floor": usable_at_floor,
        "manifold_band": manifold_band,
        "findings_count": len(serialized_findings),
        "findings": serialized_findings,
        "neutralized_text": neutralize(raw_text or ""),
    }
    digest = "sha256:" + jcs_sha256_hex(receipt_body)
    return {**receipt_body, "receipt_sha256": digest}


def verify_screen_quarantine_receipt(receipt: dict[str, Any]) -> bool:
    """Verify the tamper-evident RFC 8785 JCS SHA-256 digest of a quarantine receipt."""
    if not isinstance(receipt, dict):
        return False
    claimed = receipt.get("receipt_sha256")
    if not isinstance(claimed, str) or not claimed.startswith("sha256:"):
        return False
    body = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    expected = "sha256:" + jcs_sha256_hex(body)
    return hmac.compare_digest(claimed, expected)
