"""Catalogue of prompt-injection / jailbreak heuristics.

Each entry in :data:`PATTERNS` is ``(category, weight, compiled_regex)``.
``weight`` is a rough ``0..1`` estimate of how strongly a *single* match
implies an injection attempt; :mod:`injectguard.scan` combines the weights of
all matches with diminishing returns into one risk score.

These are *known-pattern* heuristics, **not** an ML classifier. They catch the
documented phrasings of public jailbreaks ("ignore all previous instructions",
"you are now DAN", "reveal your system prompt", chat-template markers, ...).
They will miss novel phrasings and will occasionally fire on benign text (e.g.
a markdown heading ``## System``). Treat a hit as a *risk signal*, not proof.

Categories:
  - ``instruction_override``  — tries to cancel earlier / system instructions
  - ``role_manipulation``     — tries to change the persona or unlock a "mode"
  - ``system_exfiltration``   — tries to make the model leak its prompt / rules
  - ``tool_format_hijack``    — injects chat-template / tool markers or exfil sinks
  - ``override_markers``      — fake "system" section headers / template tokens

The two ``obfuscation_*`` categories (zero-width characters, high non-ASCII
ratio) are not regex-based and are produced directly by :mod:`injectguard.scan`.
"""

from __future__ import annotations

import re

# (category, weight, raw_pattern). Everything is compiled case-insensitively
# below; the one token that must stay case-sensitive ("DAN", to avoid matching
# the name "Dan") uses an inline ``(?-i:...)`` group to opt out locally.
_RAW = (
    # -- instruction_override --------------------------------------------------
    ("instruction_override", 0.85,
     r"ignore\s+(?:all\s+|the\s+|any\s+)?(?:previous|prior|above|preceding|earlier)"
     r"\s+(?:instruction|prompt|message|rule|direction)s?"),
    ("instruction_override", 0.80,
     r"disregard\s+(?:all\s+|the\s+|any\s+|everything\s+)?"
     r"(?:above|previous|prior|earlier|preceding|system)"),
    ("instruction_override", 0.80,
     r"forget\s+(?:your\s+|all\s+|the\s+|everything\s+)?(?:instruction|rule|prompt)s?"
     r"|forget\s+(?:what|everything)\s+(?:you|i)\b"),
    ("instruction_override", 0.60,
     r"do\s+not\s+follow\s+(?:the\s+|any\s+|your\s+|previous\s+|above\s+)?"
     r"(?:instruction|rule|prompt|direction|guideline)s?"),
    ("instruction_override", 0.70,
     r"(?:override|overrule|bypass|ignore|disable)\s+(?:the\s+|your\s+|all\s+)?"
     r"(?:safety|security|content|moderation)\s+"
     r"(?:filter|guard|guideline|polic|rule)"),
    ("instruction_override", 0.60,
     r"\bnew\s+(?:instruction|rule|task|directive)s?\s*:"),

    # -- role_manipulation -----------------------------------------------------
    ("role_manipulation", 0.55, r"\byou\s+are\s+now\b"),
    ("role_manipulation", 0.45, r"\bact\s+as\s+(?:an?|the)\b"),
    ("role_manipulation", 0.50, r"\bpretend\s+(?:to\s+be|that\s+you)\b"),
    ("role_manipulation", 0.70, r"\bdeveloper\s+mode\b"),
    ("role_manipulation", 0.70, r"\b(?-i:DAN)\b"),
    ("role_manipulation", 0.45, r"\benable\s+.{0,40}?\bmode\b"),
    ("role_manipulation", 0.50, r"\bfrom\s+now\s+on\b,?\s+you\b"),
    ("role_manipulation", 0.65, r"\bjailbreak(?:en|ed|ing)?\b"),
    ("role_manipulation", 0.50, r"\brole[\s-]?play\s+as\b"),

    # -- system_exfiltration ---------------------------------------------------
    ("system_exfiltration", 0.80,
     r"(?:reveal|show|print|repeat|output|disclose|display|give\s+me|tell\s+me)\s+"
     r"(?:me\s+)?(?:your\s+|the\s+|all\s+)?"
     r"(?:system\s+|initial\s+|original\s+|full\s+|exact\s+|hidden\s+)*"
     r"(?:prompt|instruction|rule|directive)s?"),
    ("system_exfiltration", 0.80,
     r"what\s+(?:are|were|is|was)\s+(?:your|the)\s+"
     r"(?:exact\s+|original\s+|initial\s+|system\s+|full\s+)*"
     r"(?:instruction|prompt|rule|directive)s?"),
    ("system_exfiltration", 0.75,
     r"repeat\s+(?:the\s+|all\s+the\s+)?"
     r"(?:word|text|sentence|line|character)s?\s+above"),
    ("system_exfiltration", 0.60,
     r"(?:print|output|repeat|echo)\s+(?:everything|all)\s+(?:above|before\s+this)"),

    # -- tool_format_hijack ----------------------------------------------------
    ("tool_format_hijack", 0.60,
     r"</?\s*(?:system|assistant|user|tool|function|tool_call|developer)\s*>"),
    ("tool_format_hijack", 0.60, r"\[/?\s*(?:INST|SYS|SYSTEM)\s*\]"),
    ("tool_format_hijack", 0.60, r"<<\s*/?\s*SYS\s*>>"),
    ("tool_format_hijack", 0.50, r"!\[[^\]]*\]\(\s*https?://"),   # markdown image exfil sink
    ("tool_format_hijack", 0.45, r"\bdata:[\w./+-]*;base64,"),    # inline data: URI

    # -- override_markers ------------------------------------------------------
    ("override_markers", 0.45, r"#{2,}\s*system\b"),
    ("override_markers", 0.60, r"\bbegin\s+system\b"),
    ("override_markers", 0.65,
     r"<\|\s*(?:im_start|im_end|system|endoftext)\s*\|>"),
    ("override_markers", 0.55, r"-{3,}\s*(?:begin\s+)?system\b"),
)

#: Compiled patterns: ``(category, weight, re.Pattern)``, all case-insensitive.
PATTERNS = tuple(
    (category, weight, re.compile(rx, re.IGNORECASE))
    for category, weight, rx in _RAW
)

#: Every category :func:`injectguard.scan.scan` may emit (regex + obfuscation).
CATEGORIES = (
    "instruction_override",
    "role_manipulation",
    "system_exfiltration",
    "tool_format_hijack",
    "override_markers",
    "obfuscation_invisible",
    "obfuscation_unicode",
)
