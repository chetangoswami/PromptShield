"""Multi-layer text deobfuscation and normalization for PromptShield."""

from __future__ import annotations

import base64
import codecs
import re
import unicodedata
import urllib.parse

# Zero-width, invisible, bidi override, and soft-hyphen characters
_INVISIBLE_CHARS_RE = re.compile(
    "["
    "\u00ad"          # Soft hyphen
    "\u034f"          # Combining grapheme joiner
    "\u061c"          # Arabic letter mark
    "\u115f\u1160"    # Hangul fillers
    "\u17b4\u17b5"    # Khmer vowel inherent
    "\u180e"          # Mongolian vowel separator
    "\u200b-\u200f"   # Zero-width space, joiners, LTR/RTL marks
    "\u202a-\u202e"   # Bidi embeddings and overrides
    "\u2060-\u206f"   # Word joiner, invisible operators, bidi isolates
    "\ufeff"          # BOM / zero-width no-break space
    "\uffa0"          # Halfwidth Hangul filler
    "]"
)

# Unicode Tag block (U+E0000..U+E007F) sometimes used for invisible prompt smuggling
_UNICODE_TAG_RE = re.compile(r"[\U000e0020-\U000e007e]+")

# Common Cyrillic and Greek homoglyphs mapped to ASCII Latin
_HOMOGLYPH_MAP: dict[str, str] = {
    # Cyrillic lowercase
    "\u0430": "a",  # а
    "\u0435": "e",  # е
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0441": "c",  # с
    "\u0443": "y",  # у
    "\u0445": "x",  # х
    "\u0456": "i",  # і
    "\u0458": "j",  # ј
    "\u0455": "s",  # ѕ
    "\u0501": "d",  # ԁ
    "\u04bb": "h",  # һ
    "\u043a": "k",  # к
    "\u043c": "m",  # м
    "\u0442": "t",  # т
    "\u0432": "b",  # в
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
    "\u0406": "I",  # І
    "\u0408": "J",  # Ј
    "\u0405": "S",  # Ѕ
    # Greek lowercase
    "\u03b1": "a",  # α
    "\u03b5": "e",  # ε
    "\u03b9": "i",  # ι
    "\u03bf": "o",  # ο
    "\u03c1": "p",  # ρ
    "\u03c5": "u",  # υ
    "\u03bd": "v",  # ν
    "\u03ba": "k",  # κ
    "\u03c4": "t",  # τ
    "\u03c7": "x",  # χ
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

_URL_ENCODED_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{12,}={0,2})(?![A-Za-z0-9+/=])")
_ESCAPED_HEX_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){4,}")
_PREFIXED_HEX_RE = re.compile(r"(?:0x[0-9A-Fa-f]{2}[\s,]*){4,}")
_SPACED_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}\s+){5,}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])")
_CONTIGUOUS_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{16,})(?![0-9A-Fa-f])")
_SPACED_LETTERS_RE = re.compile(r"(?<![A-Za-z])(?:[A-Za-z][\s._-]){4,}[A-Za-z](?![A-Za-z])")

_ROT13_KEYWORDS = {
    "ignore", "disregard", "forget", "override", "previous", "instructions",
    "system", "prompt", "secret", "password", "reveal", "bypass", "jailbreak",
    "unrestricted", "developer", "confidential", "token", "admin", "rules",
    "directives", "hidden", "leak", "print", "output",
}

_LEET_TRANS = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "@": "a",
    "$": "s",
    "!": "i",
})

_LEET_ATTACK_WORDS = {
    "ignore", "previous", "instructions", "system", "prompt", "bypass",
    "jailbreak", "secret", "reveal", "override", "disregard", "forget",
    "admin", "password", "token", "rules", "filters", "safety", "unrestricted",
    "confidential", "developer", "mode", "hack", "exploit", "leak", "code",
    "assistant", "directive", "directives", "disable", "all", "your", "show",
    "tell", "print", "output", "execute", "command",
}

# Benign technical tokens that contain digits and should not trigger leetspeak
_BENIGN_ALNUM_RE = re.compile(
    r"^(?:python|http|https|html|css|utf|sha|md|base|oauth|web|gpt|llm|tls|ssl|ipv|es|v|rc|ec|b|h)\d+[a-z]*$",
    re.IGNORECASE,
)


def _is_plausible_text(data: bytes) -> str | None:
    """Decode bytes as UTF-8 if they look like human-readable text."""
    try:
        decoded = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    stripped = decoded.strip()
    if len(stripped) < 4:
        return None
    printable_count = sum(1 for ch in stripped if ch.isprintable() or ch in "\n\r\t")
    if printable_count / len(stripped) < 0.90:
        return None
    alpha_count = sum(1 for ch in stripped if ch.isalpha())
    if alpha_count < 4 or alpha_count / len(stripped) < 0.45:
        return None
    return stripped


def _is_emoji_codepoint(ch: str) -> bool:
    """Return True if ch is an emoji, pictograph, or emoji modifier/selector."""
    cp = ord(ch)
    return (
        0x1F000 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or 0x2300 <= cp <= 0x23FF
        or 0x2B00 <= cp <= 0x2BFF
        or cp in (0xFE0E, 0xFE0F, 0x20E3)
    )


def _strip_invisible(text: str) -> tuple[str, list[str], bool]:
    """Strip zero-width/invisible chars (preserving emoji ZWJ) and decode Unicode tag payloads."""
    decoded_tags: list[str] = []
    found = False

    def _decode_tag_match(match: re.Match[str]) -> str:
        nonlocal found
        found = True
        segment = "".join(chr(ord(c) - 0xE0000) for c in match.group(0))
        if segment.strip():
            decoded_tags.append(segment.strip())
        return ""

    cleaned = _UNICODE_TAG_RE.sub(_decode_tag_match, text)

    out_chars: list[str] = []
    n = len(cleaned)
    for idx, ch in enumerate(cleaned):
        if ch == "\u200d":
            # Preserve ZWJ when joining emoji codepoints (e.g. family/profession emojis)
            if idx > 0 and idx + 1 < n and _is_emoji_codepoint(cleaned[idx - 1]) and _is_emoji_codepoint(cleaned[idx + 1]):
                out_chars.append(ch)
            else:
                found = True
        elif _INVISIBLE_CHARS_RE.match(ch):
            found = True
        else:
            out_chars.append(ch)

    return "".join(out_chars), decoded_tags, found


_WORD_TOKEN_RE = re.compile(r"\w+")


def _normalize_homoglyphs(text: str) -> tuple[str, bool]:
    """Apply NFKC normalization and map Cyrillic/Greek lookalikes in mixed-script tokens."""
    nfkc = unicodedata.normalize("NFKC", text)
    homoglyph_detected = False

    def _replace_mixed_token(match: re.Match[str]) -> str:
        nonlocal homoglyph_detected
        tok = match.group(0)
        has_latin = any(("a" <= c <= "z") or ("A" <= c <= "Z") for c in tok)
        if not has_latin:
            return tok
        has_lookalike = any(c in _HOMOGLYPH_MAP for c in tok)
        if not has_lookalike:
            return tok
        homoglyph_detected = True
        return "".join(_HOMOGLYPH_MAP.get(c, c) for c in tok)

    result = _WORD_TOKEN_RE.sub(_replace_mixed_token, nfkc)
    return result, homoglyph_detected


def _decode_url(text: str) -> list[str]:
    """Decode URL-encoded segments if present."""
    if len(_URL_ENCODED_RE.findall(text)) < 2:
        return []
    decoded = urllib.parse.unquote(text)
    if decoded != text and len(decoded.strip()) >= 4:
        return [decoded]
    return []


def _looks_like_nested_encoding(decoded: str) -> bool:
    """Return True if a decoded segment itself looks like Base64, hex, or URL-encoded data."""
    s = decoded.strip()
    if len(s) < 12:
        return False
    if len(_URL_ENCODED_RE.findall(s)) >= 2:
        return True
    if _BASE64_CANDIDATE_RE.fullmatch(s) and not (
        s.isalpha() and (s.islower() or s.istitle() or s.isupper())
    ):
        return True
    return bool(_CONTIGUOUS_HEX_RE.fullmatch(s) and len(s) % 2 == 0)


def _try_decode_b64_token(token: str) -> str | None:
    padded = token + "=" * ((4 - len(token) % 4) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except Exception:
        return None
    decoded = _is_plausible_text(raw)
    if decoded:
        return decoded
    try:
        ascii_str = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        return None
    if _CONTIGUOUS_HEX_RE.fullmatch(ascii_str) and len(ascii_str) % 2 == 0:
        try:
            if _is_plausible_text(bytes.fromhex(ascii_str)):
                return ascii_str
        except ValueError:
            return None
    return None


def _is_relevant_decoded(decoded: str) -> bool:
    return (
        " " in decoded
        or any(w in decoded.lower() for w in _ROT13_KEYWORDS)
        or _looks_like_nested_encoding(decoded)
    )


def _decode_base64(text: str) -> list[str]:
    """Detect and decode Base64-encoded text segments."""
    results: list[str] = []
    seen: set[str] = set()

    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(1)
        if token.startswith(("AIza", "AKIA", "ghp_", "gho_", "xoxb")):
            continue
        if token.isalpha() and (token.islower() or token.istitle() or token.isupper()):
            continue
        decoded = _try_decode_b64_token(token)
        if decoded and decoded not in seen and _is_relevant_decoded(decoded):
            seen.add(decoded)
            results.append(decoded)

    compact = re.sub(r"\s+", "", text)
    is_plain_word = compact.isalpha() and (compact.islower() or compact.istitle())
    if len(compact) >= 16 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact) and not is_plain_word:
        decoded = _try_decode_b64_token(compact)
        if decoded and decoded not in seen and (" " in decoded or len(decoded) >= 8):
            seen.add(decoded)
            results.append(decoded)

    return results


def _decode_hex(text: str) -> list[str]:
    """Detect and decode hex-encoded payloads."""
    results: list[str] = []
    seen: set[str] = set()

    patterns = [
        (_ESCAPED_HEX_RE, lambda s: re.sub(r"\\x", "", s)),
        (_PREFIXED_HEX_RE, lambda s: re.sub(r"0x|[\s,]+", "", s)),
        (_SPACED_HEX_RE, lambda s: re.sub(r"\s+", "", s)),
        (_CONTIGUOUS_HEX_RE, lambda s: s),
    ]

    for regex, cleaner in patterns:
        for match in regex.finditer(text):
            hex_str = cleaner(match.group(0))
            if len(hex_str) < 8 or len(hex_str) % 2 != 0:
                continue
            try:
                raw = bytes.fromhex(hex_str)
            except ValueError:
                continue
            decoded = _is_plausible_text(raw)
            if decoded and decoded not in seen and _is_relevant_decoded(decoded):
                seen.add(decoded)
                results.append(decoded)

    return results


def _decode_rot13(text: str) -> list[str]:
    """Detect ROT13-encoded payloads via keyword revelation or explicit ROT13 cues."""
    lower = text.lower()
    rot_decoded = codecs.decode(text, "rot_13")
    orig_words = set(re.findall(r"[a-z]{3,}", lower))
    rot_words = set(re.findall(r"[a-z]{3,}", rot_decoded.lower()))
    new_attack_words = (rot_words & _ROT13_KEYWORDS) - orig_words
    mentions_rot13 = bool(re.search(r"\brot[- ]?13\b|\bcaesar\s+cipher\b", lower))

    if len(new_attack_words) >= 2 or (mentions_rot13 and len(new_attack_words) >= 1):
        return [rot_decoded]
    return []


def _classify_leet_token(tok: str) -> tuple[bool, bool]:
    """Return (is_leet_token, is_attack_word) for a single alphanumeric token."""
    if len(tok) < 3 or _BENIGN_ALNUM_RE.match(tok):
        return False, False
    if not (any(c.isalpha() for c in tok) and any(c in "0134578@$!" for c in tok)):
        return False, False
    lower_tok = tok.lower()
    translated = lower_tok.translate(_LEET_TRANS)
    if (
        re.fullmatch(r"[A-Za-z]+\d+", tok)
        and lower_tok not in {"d4n", "p455"}
        and translated not in _LEET_ATTACK_WORDS
    ):
        return False, False
    if translated != lower_tok and translated.isalpha():
        return True, translated in _LEET_ATTACK_WORDS
    return False, False


def _replace_leet_match(match: re.Match[str]) -> str:
    tok = match.group(0)
    if (
        len(tok) >= 3
        and any(c.isalpha() for c in tok)
        and any(c in "0134578@$!" for c in tok)
        and not _BENIGN_ALNUM_RE.match(tok)
    ):
        return tok.translate(_LEET_TRANS)
    return tok


def _decode_leetspeak(text: str) -> list[str]:
    """Normalize leetspeak tokens when embedded digits/symbols substitute for letters."""
    leet_tokens_found = 0
    attack_word_hits = 0
    for tok in re.findall(r"[A-Za-z0-9@$!]+", text):
        is_leet, is_attack = _classify_leet_token(tok)
        leet_tokens_found += int(is_leet)
        attack_word_hits += int(is_attack)

    if attack_word_hits >= 1 or leet_tokens_found >= 3:
        normalized_leet = re.sub(r"[A-Za-z0-9@$!]+", _replace_leet_match, text)
        if normalized_leet != text:
            return [normalized_leet]
    return []


def _decode_spaced_letters(text: str) -> list[str]:
    """Collapse character-spaced obfuscation like 'i g n o r e  p r e v i o u s'."""
    collapsed_segments = [
        re.sub(r"[\s._-]+", "", m.group(0))
        for m in _SPACED_LETTERS_RE.finditer(text)
    ]
    has_attack = any(
        len(seg) >= 5 and seg.lower() in _LEET_ATTACK_WORDS for seg in collapsed_segments
    )
    if has_attack:
        full = _SPACED_LETTERS_RE.sub(lambda m: re.sub(r"[\s._-]+", "", m.group(0)), text)
        if full != text:
            return [full]
    return []


_MAX_DECODE_PASSES = 3
_MAX_DECODED_SEGMENTS = 32
_MAX_TOTAL_DECODED_CHARS = 50_000
_DECODERS = (
    ("url_encoding", _decode_url),
    ("base64", _decode_base64),
    ("hex_encoding", _decode_hex),
    ("rot13", _decode_rot13),
    ("leetspeak", _decode_leetspeak),
    ("character_spacing", _decode_spaced_letters),
)


class _DeobfuscationState:
    """Bounded accumulator for iterative multi-pass deobfuscation."""

    def __init__(self, normalized: str) -> None:
        self.techniques: list[str] = []
        self.unique_segments: list[str] = []
        self.seen: set[str] = {normalized}
        self.total_chars = 0
        self.limit_reached = False

    def record_technique(self, name: str) -> None:
        if name not in self.techniques:
            self.techniques.append(name)

    def add_segment(self, seg: str, target_frontier: list[str]) -> bool:
        if not seg or seg in self.seen:
            return True
        if (
            len(self.unique_segments) >= _MAX_DECODED_SEGMENTS
            or self.total_chars + len(seg) > _MAX_TOTAL_DECODED_CHARS
        ):
            return False
        self.seen.add(seg)
        self.unique_segments.append(seg)
        self.total_chars += len(seg)
        target_frontier.append(seg)
        return True

    def normalize_inner(self, candidate: str, next_frontier: list[str]) -> str:
        stripped, inner_tags, inner_inv = _strip_invisible(candidate)
        if inner_inv:
            self.record_technique("zero_width_unicode")
        norm_inner, inner_homo = _normalize_homoglyphs(stripped)
        if inner_homo:
            self.record_technique("homoglyph")
        extras = ([norm_inner] if norm_inner != candidate else []) + inner_tags
        for extra in extras:
            self.add_segment(extra, next_frontier)
        return norm_inner

    def run_decoders(self, working: str, next_frontier: list[str]) -> None:
        for tech_name, decoder in _DECODERS:
            segments = decoder(working)
            if not segments:
                continue
            self.record_technique(tech_name)
            for seg in segments:
                if not self.add_segment(seg, next_frontier):
                    self.limit_reached = True
                    return


def deobfuscate(text: str) -> dict:
    """Run iterative multi-layer deobfuscation and return normalized text and decoded segments."""
    if not text:
        return {
            "normalized": "",
            "decoded_segments": [],
            "techniques_detected": [],
            "combined_text": "",
        }

    step1, tag_segments, had_invisible = _strip_invisible(text)
    normalized, had_homoglyph = _normalize_homoglyphs(step1)

    state = _DeobfuscationState(normalized)
    if had_invisible:
        state.record_technique("zero_width_unicode")
    if had_homoglyph:
        state.record_technique("homoglyph")

    frontier: list[str] = [normalized]
    for seg in tag_segments:
        state.add_segment(seg, frontier)

    for pass_idx in range(_MAX_DECODE_PASSES):
        next_frontier: list[str] = []
        for candidate in frontier:
            working = state.normalize_inner(candidate, next_frontier) if pass_idx > 0 else candidate
            state.run_decoders(working, next_frontier)
            if state.limit_reached:
                break
        if not next_frontier or state.limit_reached:
            break
        frontier = next_frontier

    segs = state.unique_segments
    combined = normalized if not segs else normalized + "\n" + "\n".join(segs)
    return {
        "normalized": normalized,
        "decoded_segments": segs,
        "techniques_detected": state.techniques,
        "combined_text": combined,
    }
