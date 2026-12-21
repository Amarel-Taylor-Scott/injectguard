"""injectguard: heuristic prompt-injection and screen/DOM quarantine scorer.

Stdlib only, deterministic. Scan retrieved docs, tool outputs, web pages,
Computer-Use screen/DOM captures, and user input for known injection patterns
before feeding them to an LLM or Org Brain, then score or neutralize them:

    from injectguard import (
        scan, score, is_suspicious, neutralize,
        evaluate_screen_quarantine, verify_screen_quarantine_receipt,
    )

    receipt = evaluate_screen_quarantine(dom_dump, source_ref="https://example.com")
    # receipt["screen_usable_confidence_0_100"] in 0..100 (70.0 default usable floor)

A defensive heuristic layer: it catches known patterns and raises continuous
analog risk and usable-confidence signals. It is not an ML classifier and not a
guarantee.
"""

from .scan import Finding, scan, score, is_suspicious
from .sanitize import strip_invisible, neutralize
from .patterns import PATTERNS, CATEGORIES
from .screen_quarantine import (
    canonical_jcs_bytes,
    evaluate_screen_quarantine,
    jcs_sha256_hex,
    load_screen_quarantine_grid,
    scan_screen_surface,
    verify_screen_quarantine_receipt,
)

__all__ = [
    "Finding", "scan", "score", "is_suspicious",
    "strip_invisible", "neutralize",
    "PATTERNS", "CATEGORIES",
    "load_screen_quarantine_grid",
    "canonical_jcs_bytes",
    "jcs_sha256_hex",
    "scan_screen_surface",
    "evaluate_screen_quarantine",
    "verify_screen_quarantine_receipt",
]
__version__ = "0.2.0"
