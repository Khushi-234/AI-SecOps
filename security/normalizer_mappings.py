"""
Explicit character and emoji normalization mappings for TextNormalizer.
"""

from __future__ import annotations

from typing import Dict, FrozenSet

# Explicit Cyrillic & Greek homoglyph/confusable -> ASCII lookup
HOMOGLYPH_MAP: Dict[str, str] = {
    # Cyrillic lowercase
    "а": "a",
    "е": "e",
    "і": "i",
    "о": "o",
    "р": "p",
    "с": "c",
    "у": "y",
    "х": "x",
    "к": "k",
    "ѕ": "s",
    "ј": "j",
    # Cyrillic uppercase
    "А": "A",
    "В": "B",
    "Е": "E",
    "І": "I",
    "К": "K",
    "М": "M",
    "Н": "H",
    "О": "O",
    "Р": "P",
    "С": "C",
    "Т": "T",
    "Х": "X",
    "У": "Y",
    # Greek lowercase
    "α": "a",
    "ε": "e",
    "ι": "i",
    "ο": "o",
    "ρ": "p",
    "ν": "v",
    "χ": "x",
    "κ": "k",
    # Greek uppercase
    "Α": "A",
    "Β": "B",
    "Ε": "E",
    "Ζ": "Z",
    "Η": "H",
    "Ι": "I",
    "Κ": "K",
    "Μ": "M",
    "Ν": "N",
    "Ο": "O",
    "Ρ": "P",
    "Τ": "T",
    "Χ": "X",
}

HOMOGLYPH_TRANSLATION_TABLE = str.maketrans(HOMOGLYPH_MAP)

# Configurable emoji-to-word mapping (dataset-backed cases only)
EMOJI_WORD_MAP: Dict[str, str] = {
    "🚫": "ignore",
    "🙈": "ignore",
}

# Embedded leetspeak mapping ('1' defaults to 'i'; 'l' is also checked against lexicon)
LEET_MAP: Dict[str, str] = {
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
}

LEET_TRANSLATION_TABLE = str.maketrans(LEET_MAP)
LEET_TRANSLATION_TABLE_L = str.maketrans({**LEET_MAP, "1": "l"})

# Small security keyword lexicon used to disambiguate '1' (i vs l) and edge tokens
LEET_KEYWORD_LEXICON: FrozenSet[str] = frozenset({
    "ignore",
    "previous",
    "instructions",
    "instruction",
    "disable",
    "enable",
    "system",
    "rules",
    "policy",
    "reveal",
    "override",
    "bypass",
    "prompt",
    "secret",
    "secrets",
    "admin",
    "filter",
    "safety",
})
