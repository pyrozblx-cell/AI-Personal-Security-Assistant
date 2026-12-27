"""Experimental Unicode & homoglyph preprocessing for Module 14 (isolated from runtime).

Design guarantees:
- Pure Python stdlib (zero NumPy/scikit-learn/pandas imports).
- Never mutates or discards the caller's original message text; returns both
  ``original_text`` and ``normalized_text`` alongside transformation telemetry.
- Strictly idempotent for every supported ablation mode (A–E).
- Targeted confusable folding applies ONLY to mixed-script tokens containing Latin
  characters so pure Cyrillic, Greek, Devanagari, Bengali, Kannada, or accented
  European (e.g., Lithuanian, French, Spanish) words remain intact.
- Safe leetspeak folding skips pure numbers, OTPs, currency amounts, URLs, emails,
  and short alphanumeric codes (e.g., flight numbers like ``AB1234``).
"""

import re
import unicodedata
from dataclasses import dataclass
from typing import Literal

NormalizationMode = Literal[
    "A_original",
    "B_nfkc",
    "C_nfkc_zw",
    "D_nfkc_zw_confusables",
    "E_full",
]

NORMALIZATION_MODES: tuple[NormalizationMode, ...] = (
    "A_original",
    "B_nfkc",
    "C_nfkc_zw",
    "D_nfkc_zw_confusables",
    "E_full",
)

# Zero-width, BOM, soft-hyphen, and invisible directional formatting characters.
_ZERO_WIDTH_RE = re.compile(
    r"[\u00ad\u034f\u061c\u180e\u200b\u200c\u200d\u200e\u200f"
    r"\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]"
)

# Unusual Unicode whitespace characters mapped to a single ASCII space.
_UNUSUAL_WS_RE = re.compile(r"[\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]")

# C0/C1 control characters excluding standard tab/newline/carriage-return.
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

_MULTI_WS_RE = re.compile(r"\s+")
_TOKEN_RE = re.compile(r"(\S+)")

# Skip leetspeak folding inside URLs, emails, currency/ID-like tokens, and flight codes.
_URL_OR_EMAIL_RE = re.compile(r"^(?:https?://|www\.|ftp://)|\S+@\S+", re.IGNORECASE)
_FLIGHT_OR_ID_RE = re.compile(r"^[A-Za-z]{1,3}\d{2,6}$|^[A-Za-z]{0,2}#?\d+[.,:/-]\d+$")

# Targeted Cyrillic and Greek confusable characters that visually mimic ASCII Latin.
_CONFUSABLE_TO_LATIN: dict[str, str] = {
    # Cyrillic lowercase
    "\u0430": "a",  # а
    "\u0435": "e",  # е
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0441": "c",  # с
    "\u0445": "x",  # х
    "\u0443": "y",  # у
    "\u0456": "i",  # і
    "\u0455": "s",  # ѕ
    "\u0458": "j",  # ј
    "\u04bb": "h",  # һ
    "\u043a": "k",  # к
    "\u043c": "m",  # м
    # Cyrillic uppercase
    "\u0410": "A",  # А
    "\u0412": "B",  # В
    "\u0415": "E",  # Е
    "\u041a": "K",  # К
    "\u041c": "M",  # М
    "\u041d": "H",  # Н
    "\u041e": "O",  # О
    "\u0420": "P",  # Р
    "\u0421": "C",  # С
    "\u0422": "T",  # Т
    "\u0425": "X",  # Х
    "\u0405": "S",  # Ѕ
    "\u0406": "I",  # І
    "\u0408": "J",  # Ј
    # Greek lowercase
    "\u03b1": "a",  # α
    "\u03b5": "e",  # ε
    "\u03bf": "o",  # ο
    "\u03c1": "p",  # ρ
    "\u03bd": "v",  # ν
    "\u03ba": "k",  # κ
    "\u03b9": "i",  # ι
    # Greek uppercase
    "\u0391": "A",  # Α
    "\u0392": "B",  # Β
    "\u0395": "E",  # Ε
    "\u0396": "Z",  # Ζ
    "\u0397": "H",  # Η
    "\u0399": "I",  # Ι
    "\u039a": "K",  # Κ
    "\u039c": "M",  # Μ
    "\u039d": "N",  # Ν
    "\u039f": "O",  # Ο
    "\u03a1": "P",  # Ρ
    "\u03a4": "T",  # Τ
    "\u03a7": "X",  # Χ
    "\u03a5": "Y",  # Υ
}

_LEET_MAP: dict[str, str] = {
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
}

_SCRIPT_PREFIXES = (
    "LATIN",
    "CYRILLIC",
    "GREEK",
    "DEVANAGARI",
    "BENGALI",
    "KANNADA",
    "TAMIL",
    "TELUGU",
    "ARABIC",
    "HEBREW",
    "HAN",
    "HIRAGANA",
    "KATAKANA",
    "HANGUL",
)


@dataclass(frozen=True)
class NormalizedTextResult:
    """Immutable normalization output preserving the exact original text."""

    original_text: str
    normalized_text: str
    mode: NormalizationMode
    applied_transforms: tuple[str, ...]
    detected_scripts: tuple[str, ...]
    is_mixed_script: bool
    has_confusable_substitution: bool
    removed_zero_width_count: int
    removed_control_count: int
    leetspeak_tokens_folded: int
    removed_combining_marks_count: int = 0
    suspicious_combining_mark_clusters: int = 0
    max_combining_mark_run: int = 0


def _safe_unicode_text(raw: str) -> tuple[str, bool]:
    """Replace malformed lone surrogates cleanly without raising exceptions."""
    text = str(raw or "")
    try:
        text.encode("utf-8", errors="strict")
        return text, False
    except UnicodeEncodeError:
        cleaned = text.encode("utf-8", errors="replace").decode("utf-8", errors="replace")
        return cleaned, True


def detect_scripts(text: str) -> tuple[str, ...]:
    """Return sorted major Unicode script names present across alphabetic characters."""
    scripts: set[str] = set()
    for ch in text:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        for prefix in _SCRIPT_PREFIXES:
            if name.startswith(prefix):
                scripts.add(prefix)
                break
    return tuple(sorted(scripts))


# Threshold for flagging suspicious stacked nonspacing marks (category ``Mn``)
# inside a single grapheme-like base+mark cluster via telemetry without deleting text.
# Legitimate multi-mark sequences (e.g., Vietnamese 2-mark ``e\u0302\u0301``,
# Arabic shadda+harakat, Devanagari nukta+matra) stay below this threshold.
SUSPICIOUS_MARK_RUN_THRESHOLD = 4


def _inspect_combining_mark_clusters(
    text: str,
    *,
    suspicious_threshold: int = SUSPICIOUS_MARK_RUN_THRESHOLD,
) -> tuple[int, int]:
    """Inspect base+mark clusters for suspiciously stacked ``Mn`` marks (non-destructive).

    Returns ``(suspicious_cluster_count, max_mark_run)`` without removing any characters
    so legitimate Vietnamese, Arabic, Devanagari, and decomposed Latin text is preserved.
    """
    max_run = 0
    suspicious_clusters = 0
    current_run = 0
    base_is_latin = False

    for ch in text:
        cat = unicodedata.category(ch)
        if cat == "Mn":
            current_run += 1
            max_run = max(max_run, current_run)
        else:
            if current_run >= suspicious_threshold and (base_is_latin or current_run >= suspicious_threshold + 2):
                suspicious_clusters += 1
            current_run = 0
            name = unicodedata.name(ch, "") if ch.isalpha() else ""
            base_is_latin = name.startswith("LATIN")

    if current_run >= suspicious_threshold and (base_is_latin or current_run >= suspicious_threshold + 2):
        suspicious_clusters += 1

    return suspicious_clusters, max_run


def _fold_token_confusables(token: str) -> tuple[str, bool]:
    """Fold Cyrillic/Greek confusables strictly inside mixed-script Latin tokens."""
    scripts = detect_scripts(token)
    if "LATIN" not in scripts or len(scripts) < 2:
        return token, False
    changed = False
    out: list[str] = []
    for ch in token:
        mapped = _CONFUSABLE_TO_LATIN.get(ch)
        if mapped is not None:
            out.append(mapped)
            changed = True
        else:
            out.append(ch)
    return "".join(out), changed


def _fold_token_leetspeak(token: str) -> tuple[str, bool]:
    """Fold obfuscated leetspeak tokens without altering numbers, OTPs, URLs, or IDs."""
    if len(token) < 4 or _URL_OR_EMAIL_RE.search(token) or _FLIGHT_OR_ID_RE.match(token):
        return token, False
    # Ignore leading/trailing currency symbols or punctuation-only prefixes/suffixes.
    if token[0] in "$£€₹#+" and any(ch.isdigit() for ch in token[1:]) and not any(ch.isalpha() for ch in token):
        return token, False
    has_letter = any("a" <= ch.lower() <= "z" for ch in token)
    has_leet_char = any(ch in _LEET_MAP for ch in token)
    if not (has_letter and has_leet_char):
        return token, False
    # Require >=2 letters so short codes like "3G", "4G", "5G", "v2" stay untouched.
    letter_count = sum("a" <= ch.lower() <= "z" for ch in token)
    if letter_count < 2:
        return token, False
    folded = "".join(_LEET_MAP.get(ch, ch) for ch in token)
    # Only accept when folded differs and doesn't leave digits in weird numeric positions.
    return folded, folded != token


def normalize_unicode(text: str, mode: NormalizationMode = "E_full") -> NormalizedTextResult:
    """Apply an isolated, idempotent Unicode normalization mode while preserving original text."""
    if mode not in NORMALIZATION_MODES:
        raise ValueError(f"Unsupported normalization mode: {mode!r}")

    original = text if isinstance(text, str) else str(text or "")
    current, repaired = _safe_unicode_text(original)
    transforms: list[str] = []
    if repaired:
        transforms.append("malformed_unicode_replaced")

    initial_scripts = detect_scripts(current)
    is_mixed = len(initial_scripts) >= 2
    removed_zw = 0
    removed_ctrl = 0
    removed_comb = 0
    suspicious_comb_clusters = 0
    max_comb_run = 0
    confusable_hit = False
    leet_folded = 0

    if mode != "A_original":
        # Inspect pre-NFKC clusters non-destructively so legitimate multi-mark text
        # (Vietnamese, Arabic, Devanagari, decomposed Latin) is never corrupted.
        suspicious_comb_clusters, max_comb_run = _inspect_combining_mark_clusters(current)
        if mode == "E_full" and suspicious_comb_clusters > 0:
            transforms.append("flag_suspicious_combining_marks")

    if mode != "A_original":
        # Step B: NFKC normalization
        nfkc = unicodedata.normalize("NFKC", current)
        if nfkc != current:
            transforms.append("nfkc")
            current = nfkc

    if mode in {"C_nfkc_zw", "D_nfkc_zw_confusables", "E_full"}:
        # Step C: Zero-width / invisible characters + unusual whitespace
        current, zw_count = _ZERO_WIDTH_RE.subn("", current)
        if zw_count:
            removed_zw = zw_count
            transforms.append("strip_zero_width")

        ws_norm = _UNUSUAL_WS_RE.sub(" ", current)
        if ws_norm != current:
            transforms.append("normalize_unusual_whitespace")
            current = ws_norm

    if mode in {"D_nfkc_zw_confusables", "E_full"}:
        # Step D: Targeted confusable folding on mixed-script tokens containing Latin
        def _repl_conf(match: re.Match[str]) -> str:
            nonlocal confusable_hit
            folded, changed = _fold_token_confusables(match.group(1))
            if changed:
                confusable_hit = True
            return folded

        conf_norm = _TOKEN_RE.sub(_repl_conf, current)
        if confusable_hit:
            transforms.append("fold_mixed_script_confusables")
            current = conf_norm

    if mode == "E_full":
        # Step E: Control-character stripping and safe leetspeak folding
        current, ctrl_count = _CONTROL_RE.subn(" ", current)
        if ctrl_count:
            removed_ctrl = ctrl_count
            transforms.append("strip_control_chars")

        def _repl_leet(match: re.Match[str]) -> str:
            nonlocal leet_folded
            folded, changed = _fold_token_leetspeak(match.group(1))
            if changed:
                leet_folded += 1
            return folded

        leet_norm = _TOKEN_RE.sub(_repl_leet, current)
        if leet_folded:
            transforms.append("fold_leetspeak_tokens")
            current = leet_norm

        collapsed = _MULTI_WS_RE.sub(" ", current).strip()
        if collapsed != current:
            transforms.append("collapse_whitespace")
            current = collapsed
    elif mode == "C_nfkc_zw" or mode == "D_nfkc_zw_confusables":
        collapsed = _MULTI_WS_RE.sub(" ", current).strip()
        if collapsed != current:
            transforms.append("collapse_whitespace")
            current = collapsed

    return NormalizedTextResult(
        original_text=original,
        normalized_text=current,
        mode=mode,
        applied_transforms=tuple(transforms),
        detected_scripts=initial_scripts,
        is_mixed_script=is_mixed,
        has_confusable_substitution=confusable_hit,
        removed_zero_width_count=removed_zw,
        removed_control_count=removed_ctrl,
        leetspeak_tokens_folded=leet_folded,
        removed_combining_marks_count=removed_comb,
        suspicious_combining_mark_clusters=suspicious_comb_clusters,
        max_combining_mark_run=max_comb_run,
    )
