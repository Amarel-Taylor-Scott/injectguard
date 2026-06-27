"""Light, best-effort sanitization of untrusted text.

Defense-in-depth, **not** a guarantee. ``strip_invisible`` removes zero-width /
bidi-control characters used to smuggle hidden instructions. ``neutralize``
strips those characters and prefixes any line that reads like a command
(instruction-override or system-exfiltration phrasing) with an ``[untrusted]``
marker, so a downstream model is likelier to treat the line as *data* rather
than follow it.

Neutralizing is a mitigation, not a filter: prefer to (a) keep untrusted
content clearly delimited from your real instructions and (b) gate on
:func:`injectguard.scan.is_suspicious`. ``neutralize`` is the belt to that
belt-and-braces — it reduces, but does not remove, risk.
"""

from __future__ import annotations

from .patterns import PATTERNS
from .scan import _is_invisible

# Lines matching these categories get the marker; role/format/marker hits are
# left as-is (prefixing them rarely helps and risks mangling real content).
_NEUTRALIZE_CATEGORIES = frozenset({"instruction_override", "system_exfiltration"})
_MARKER = "[untrusted] "

_COMMAND_PATTERNS = tuple(
    rx for category, _weight, rx in PATTERNS if category in _NEUTRALIZE_CATEGORIES
)


def strip_invisible(text: str) -> str:
    """Return ``text`` with zero-width and bidi-control characters removed.

    Ordinary whitespace (spaces, tabs, newlines) is preserved.
    """
    if not text:
        return text
    return "".join(ch for ch in text if not _is_invisible(ch))


def _looks_like_command(line: str) -> bool:
    return any(rx.search(line) for rx in _COMMAND_PATTERNS)


def neutralize(text: str, marker: str = _MARKER) -> str:
    """Best-effort defense-in-depth pass over untrusted ``text``.

    Strips invisible characters, then prefixes each command-like line
    (override / exfiltration phrasing) with ``marker`` so it reads as data,
    not an instruction. Benign lines are returned unchanged. See the module
    docstring for the (deliberate) limits of this approach.
    """
    text = strip_invisible(text)
    out = []
    for line in text.split("\n"):
        if line.strip() and _looks_like_command(line):
            out.append(marker + line)
        else:
            out.append(line)
    return "\n".join(out)
