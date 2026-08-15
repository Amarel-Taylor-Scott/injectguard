"""UNG node adapters for injectguard — pure, JSON-in/JSON-out wrappers.

Each function wraps a documented injectguard API with JSON-serializable inputs
and outputs only (dict/list/str/int/float/bool/None); Finding dataclasses
become dicts. Single-output nodes return the output value directly. No I/O,
no network, no filesystem access.
"""

from __future__ import annotations

from dataclasses import asdict

from .sanitize import neutralize as _neutralize, strip_invisible as _strip_invisible
from .scan import is_suspicious as _is_suspicious, scan as _scan, score as _score


def scan_text(text: str) -> list:
    """Return every injection/jailbreak risk signal as {category, weight, match, line}."""
    return [asdict(f) for f in _scan(text)]


def score_text(text: str) -> float:
    """Combine all risk signals into one score in [0, 1] with diminishing returns."""
    return _score(text)


def is_suspicious_text(text: str, threshold: float = 0.5) -> bool:
    """Return True when the combined risk score reaches the threshold."""
    return _is_suspicious(text, threshold)


def strip_invisible_chars(text: str) -> str:
    """Remove zero-width and bidi-control characters from the text."""
    return _strip_invisible(text)


def neutralize_text(text: str, marker: str = "[untrusted] ") -> str:
    """Strip invisible characters and prefix command-like lines with a marker."""
    return _neutralize(text, marker=marker)


_TAGS = ["license.mit", "runtime.python", "dependency-free"]


def _node(fn, action, caps, summary, outputs, parameters=None):
    return {
        "fn": fn,
        "id": "amarel.injectguard." + action,
        "capabilities": caps,
        "summary": summary,
        "inputs": [
            {"name": "text", "type_id": "amarel.types.text",
             "description": "Untrusted text headed for an LLM prompt."},
        ],
        "outputs": outputs,
        "parameters": parameters or [],
        "effects": [],
        "determinism": "deterministic",
        "idempotency": "idempotent",
        "tags": _TAGS,
    }


NODES = [
    _node(scan_text, "scan", ["security.detect-injection"],
          "Scan untrusted text for prompt-injection / jailbreak patterns and "
          "return each risk signal with its category, weight, and line.",
          [{"name": "findings", "type_id": "amarel.types.records",
            "description": "Each signal as {category, weight, match, line}."}]),
    _node(score_text, "score", ["security.score-injection"],
          "Score injection risk in [0, 1] by combining all signals with "
          "diminishing returns (1 - prod(1 - weight)).",
          [{"name": "risk", "type_id": "amarel.types.number",
            "description": "The combined risk score."}]),
    _node(is_suspicious_text, "is-suspicious", ["security.gate-injection"],
          "Gate untrusted text: True when the combined injection risk score "
          "reaches the threshold.",
          [{"name": "suspicious", "type_id": "amarel.types.flag",
            "description": "Whether the text crosses the risk threshold."}],
          [{"name": "threshold", "value_type": "number", "default": 0.5,
            "required": False}]),
    _node(strip_invisible_chars, "strip-invisible", ["security.sanitize-text"],
          "Remove zero-width and bidi-control characters that can hide or "
          "reorder injected instructions.",
          [{"name": "cleaned", "type_id": "amarel.types.text",
            "description": "The text without invisible characters."}]),
    _node(neutralize_text, "neutralize", ["security.sanitize-text"],
          "Best-effort defuse: strip invisible characters and prefix "
          "command-like lines so a model reads them as data.",
          [{"name": "neutralized", "type_id": "amarel.types.text",
            "description": "The sanitized text."}],
          [{"name": "marker", "value_type": "string", "default": "[untrusted] ",
            "required": False}]),
]
