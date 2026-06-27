"""injectguard — heuristic prompt-injection / jailbreak detector for untrusted text.

Stdlib only, deterministic. Scan retrieved docs, tool outputs, web pages, and
user input for known injection patterns *before* feeding them to an LLM, then
optionally neutralize them:

    from injectguard import scan, score, is_suspicious, neutralize

    if is_suspicious(retrieved_doc):
        retrieved_doc = neutralize(retrieved_doc)   # or drop / quarantine it

A defensive heuristic layer — it catches known patterns and raises risk
signals. It is not an ML classifier and not a guarantee.
"""

from .scan import Finding, scan, score, is_suspicious
from .sanitize import strip_invisible, neutralize
from .patterns import PATTERNS, CATEGORIES

__all__ = [
    "Finding", "scan", "score", "is_suspicious",
    "strip_invisible", "neutralize",
    "PATTERNS", "CATEGORIES",
]
__version__ = "0.1.0"
