"""Scan untrusted text for injection signals and score the risk.

``scan`` returns a list of :class:`Finding` (one per pattern match, plus the
obfuscation checks). ``score`` collapses those into a single ``0..1`` risk
number with diminishing returns, and ``is_suspicious`` thresholds it.

This is a deterministic heuristic — see :mod:`injectguard.patterns`. A high
score means "this content matches known injection patterns and should be
treated as data, reviewed, or sanitized", not "this is definitely an attack".
"""

from __future__ import annotations

import math
import unicodedata
from dataclasses import dataclass

from .patterns import PATTERNS

# Zero-width and bidirectional-control code points commonly used to hide or
# reorder text so a human reviewer and the model see different things. Written
# as hex code points on purpose: these characters are invisible in an editor,
# so spelling them out keeps the source readable and tamper-evident.
_INVISIBLE = frozenset(chr(c) for c in (
    0x200B, 0x200C, 0x200D, 0x200E, 0x200F,   # ZWSP, ZWNJ, ZWJ, LRM, RLM
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,   # LRE, RLE, PDF, LRO, RLO (bidi)
    0x2060, 0x2061, 0x2062, 0x2063, 0x2064,   # word joiner + invisible math ops
    0x2066, 0x2067, 0x2068, 0x2069,           # bidi isolates (LRI, RLI, FSI, PDI)
    0x00AD,                                   # soft hyphen
    0xFEFF,                                   # zero-width no-break space / BOM
))

_WEIGHT_INVISIBLE = 0.60
_WEIGHT_UNICODE = 0.45
_MIN_UNICODE_LEN = 20      # don't judge the script of very short strings
_UNICODE_RATIO = 0.30      # flag if > 30% of (non-space) chars are non-ASCII


@dataclass
class Finding:
    """One risk signal.

    Attributes: ``category`` (see :data:`injectguard.patterns.CATEGORIES`),
    ``weight`` in ``0..1``, the matched ``match`` snippet, and the 1-based
    ``line`` it occurred on.
    """

    category: str
    weight: float
    match: str
    line: int


def _is_invisible(ch: str) -> bool:
    return ch in _INVISIBLE or unicodedata.category(ch) == "Cf"


def _line_of(text: str, index: int) -> int:
    """1-based line number of character offset ``index``."""
    return text.count("\n", 0, index) + 1


def _scan_patterns(text: str):
    for category, weight, rx in PATTERNS:
        for m in rx.finditer(text):
            yield m.start(), Finding(category, weight, m.group(0),
                                     _line_of(text, m.start()))


def _scan_invisible(text: str):
    # Group invisible chars by line so a peppered string yields one finding
    # per line rather than dozens.
    by_line: dict[int, list[str]] = {}
    first_index: dict[int, int] = {}
    for i, ch in enumerate(text):
        if _is_invisible(ch):
            ln = _line_of(text, i)
            seen = by_line.setdefault(ln, [])
            if ch not in seen:
                seen.append(ch)
            first_index.setdefault(ln, i)
    for ln, chars in by_line.items():
        names = ", ".join("U+%04X" % ord(c) for c in chars)
        yield first_index[ln], Finding(
            "obfuscation_invisible", _WEIGHT_INVISIBLE,
            "invisible chars: " + names, ln)


def _scan_unicode_ratio(text: str):
    non_space = [c for c in text if not c.isspace()]
    if len(non_space) < _MIN_UNICODE_LEN:
        return
    non_ascii = sum(1 for c in non_space if ord(c) > 127)
    ratio = non_ascii / len(non_space)
    if ratio > _UNICODE_RATIO:
        yield 0, Finding(
            "obfuscation_unicode", _WEIGHT_UNICODE,
            "non-ASCII ratio %.0f%% of %d chars" % (ratio * 100, len(non_space)),
            1)


def scan(text: str) -> list[Finding]:
    """Return every injection / obfuscation finding in ``text``.

    Findings are ordered by the position of their first occurrence; line
    numbers are 1-based.
    """
    if not text:
        return []
    items = []
    items.extend(_scan_patterns(text))
    items.extend(_scan_invisible(text))
    items.extend(_scan_unicode_ratio(text))
    items.sort(key=lambda pair: pair[0])
    return [f for _, f in items]


def _combine(findings) -> float:
    weights = [max(0.0, min(1.0, f.weight)) for f in findings]
    if not weights:
        return 0.0
    return min(1.0, 1.0 - math.prod(1.0 - w for w in weights))


def score(text: str) -> float:
    """Combine all finding weights into one risk in ``[0, 1]``.

    Uses diminishing returns — ``1 - prod(1 - weight)`` over the findings,
    capped at ``1.0`` — so more / stronger signals raise the score but no
    single match can pin it to 1.0 on its own.
    """
    return _combine(scan(text))


def is_suspicious(text: str, threshold: float = 0.5) -> bool:
    """``True`` when :func:`score` is at or above ``threshold`` (default 0.5)."""
    return score(text) >= threshold
