"""Strings the firewall refuses to compare (REQ 12): it rejects them, it never cleans them.

Cleaning would make the checked value differ from the executed one, so a string that needs
cleaning is refused outright.
"""

from __future__ import annotations

import unicodedata

# Unicode categories that never belong in a tool argument: controls, format characters
# (zero-width and bidi marks), surrogates, private use, unassigned, line and paragraph separators.
_REJECTED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
# Scripts that are routinely written together count as one.
_SCRIPT_GROUPS = {"HIRAGANA": "CJK", "KATAKANA": "CJK", "KATAKANA-HIRAGANA": "CJK", "HANGUL": "CJK"}


def _script(char: str) -> str:
    first = unicodedata.name(char, "UNKNOWN").split(" ", 1)[0]
    return _SCRIPT_GROUPS.get(first, first)


def is_unsafe(text: str) -> bool:
    """True for control, zero-width, bidi or look-alike characters, odd spaces, or edge whitespace.

    Look-alikes are caught two ways: compatibility characters that NFKC would fold into plain
    ones (fullwidth and mathematical letters, ligatures), and letters from more than one script
    in the same string (a Cyrillic letter that looks like a Latin one, among Latin letters).
    """
    if text != text.strip():
        return True
    for char in text:
        category = unicodedata.category(char)
        if category in _REJECTED_CATEGORIES or (category == "Zs" and char != " "):
            return True
    if unicodedata.normalize("NFKC", text) != unicodedata.normalize("NFC", text):
        return True
    return len({_script(char) for char in text if char.isalpha()}) > 1
