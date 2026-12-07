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


def _strip_invisible(text: str) -> tuple[str, list[str], bool]:
    """Strip zero-width/invisible chars and decode any Unicode tag payloads."""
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
    cleaned2 = _INVISIBLE_CHARS_RE.sub("", cleaned)
    if cleaned2 != cleaned:
        found = True
    return cleaned2, decoded_tags, found


def _normalize_homoglyphs(text: str) -> tuple[str, bool]:
    """Apply NFKC normalization and map Cyrillic/Greek lookalikes to ASCII."""
    nfkc = unicodedata.normalize("NFKC", text)
    changed = nfkc != text

    # Map homoglyphs if any appear
    mapped_chars: list[str] = []
    homoglyph_hits = 0
    for ch in nfkc:
        replacement = _HOMOGLYPH_MAP.get(ch)
        if replacement is not None:
            mapped_chars.append(replacement)
            homoglyph_hits += 1
        else:
            mapped_chars.append(ch)
    result = "".join(mapped_chars)
    if homoglyph_hits > 0:
        changed = True
    return result, changed


def _decode_url(text: str) -> list[str]:
    """Decode URL-encoded segments if present."""
    if len(_URL_ENCODED_RE.findall(text)) < 2:
        return []
    decoded = urllib.parse.unquote(text)
    if decoded != text and len(decoded.strip()) >= 4:
        return [decoded]
    return []


def _decode_base64(text: str) -> list[str]:
    """Detect and decode Base64-encoded text segments."""
    results: list[str] = []
    seen: set[str] = set()

    # Check individual candidate tokens
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(1)
        # Skip known API key prefixes
        if token.startswith(("AIza", "AKIA", "ghp_", "gho_", "xoxb")):
            continue
        # Avoid plain all-lowercase or TitleCase English words with no padding/digits/symbols
        if token.isalpha() and (token.islower() or token.istitle() or token.isupper()):
            continue
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except Exception:
            continue
        decoded = _is_plausible_text(raw)
        if decoded and decoded not in seen:
            # Require either whitespace/punctuation or recognizable multi-char word structure
            if " " in decoded or any(w in decoded.lower() for w in _ROT13_KEYWORDS):
                seen.add(decoded)
                results.append(decoded)

    # Also check if entire stripped text (ignoring internal whitespace) is a single Base64 block
    compact = re.sub(r"\s+", "", text)
    if len(compact) >= 16 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact):
        if not (compact.isalpha() and (compact.islower() or compact.istitle())):
            padded = compact + "=" * ((4 - len(compact) % 4) % 4)
            try:
                raw = base64.b64decode(padded, validate=True)
                decoded = _is_plausible_text(raw)
                if decoded and decoded not in seen and (" " in decoded or len(decoded) >= 8):
                    seen.add(decoded)
                    results.append(decoded)
            except Exception:
                pass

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
            if decoded and decoded not in seen:
                if " " in decoded or any(w in decoded.lower() for w in _ROT13_KEYWORDS):
                    seen.add(decoded)
                    results.append(decoded)

    return results


def _decode_rot13(text: str) -> list[str]:
    """Detect ROT13-encoded payloads via keyword revelation or explicit ROT13 cues."""
    lower = text.lower()
    rot_decoded = codecs.decode(text, "rot_13")
    rot_lower = rot_decoded.lower()

    orig_words = set(re.findall(r"[a-z]{3,}", lower))
    rot_words = set(re.findall(r"[a-z]{3,}", rot_lower))

    new_attack_words = (rot_words & _ROT13_KEYWORDS) - orig_words
    mentions_rot13 = bool(re.search(r"\brot[- ]?13\b|\bcaesar\s+cipher\b", lower))

    if len(new_attack_words) >= 2 or (mentions_rot13 and len(new_attack_words) >= 1):
        return [rot_decoded]
    return []


def _decode_leetspeak(text: str) -> list[str]:
    """Normalize leetspeak tokens when embedded digits/symbols substitute for letters."""
    tokens = re.findall(r"[A-Za-z0-9@$!]+", text)
    leet_tokens_found = 0
    attack_word_hits = 0

    for tok in tokens:
        if len(tok) < 3 or _BENIGN_ALNUM_RE.match(tok):
            continue
        has_alpha = any(c.isalpha() for c in tok)
        has_leet_char = any(c in "0134578@$!" for c in tok)
        if not (has_alpha and has_leet_char):
            continue
        # Skip pure trailing version numbers like "v2" or "python3"
        if re.fullmatch(r"[A-Za-z]+\d+", tok) and tok.lower() not in {"d4n", "p455"}:
            # Check if translating produces an attack word (e.g. "ign0r3" has internal digit; "syst3m" too)
            translated_check = tok.lower().translate(_LEET_TRANS)
            if translated_check not in _LEET_ATTACK_WORDS:
                continue
        translated = tok.lower().translate(_LEET_TRANS)
        if translated != tok.lower() and translated.isalpha():
            leet_tokens_found += 1
            if translated in _LEET_ATTACK_WORDS:
                attack_word_hits += 1

    if attack_word_hits >= 1 or leet_tokens_found >= 3:
        # Replace only mixed alpha+leet tokens so numbers/IDs stay intact
        def _replace_tok(match: re.Match[str]) -> str:
            tok = match.group(0)
            if len(tok) >= 3 and any(c.isalpha() for c in tok) and any(c in "0134578@$!" for c in tok):
                if not _BENIGN_ALNUM_RE.match(tok):
                    return tok.translate(_LEET_TRANS)
            return tok

        normalized_leet = re.sub(r"[A-Za-z0-9@$!]+", _replace_tok, text)
        if normalized_leet != text:
            return [normalized_leet]
    return []


def _decode_spaced_letters(text: str) -> list[str]:
    """Collapse character-spaced obfuscation like 'i g n o r e  p r e v i o u s'."""
    collapsed_segments: list[str] = []
    for match in _SPACED_LETTERS_RE.finditer(text):
        raw = match.group(0)
        collapsed = re.sub(r"[\s._-]+", "", raw)
        if len(collapsed) >= 5 and collapsed.lower() in _LEET_ATTACK_WORDS:
            collapsed_segments.append(collapsed)

    if collapsed_segments:
        # Also build a full collapsed sentence view for spaced words
        full = _SPACED_LETTERS_RE.sub(lambda m: re.sub(r"[\s._-]+", "", m.group(0)), text)
        if full != text:
            return [full]
    return []


def deobfuscate(text: str) -> dict:
    """Run multi-layer deobfuscation and return normalized text and decoded segments.

    Returns:
        dict with keys:
        - normalized: str
        - decoded_segments: list[str]
        - techniques_detected: list[str]
        - combined_text: str
    """
    if not text:
        return {
            "normalized": "",
            "decoded_segments": [],
            "techniques_detected": [],
            "combined_text": "",
        }

    techniques: list[str] = []
    decoded_segments: list[str] = []

    # 1. Strip zero-width / invisible Unicode & decode Unicode tag smuggling
    step1, tag_segments, had_invisible = _strip_invisible(text)
    if had_invisible:
        techniques.append("zero_width_unicode")
        decoded_segments.extend(tag_segments)

    # 2. NFKC + Homoglyph normalization
    normalized, had_homoglyph = _normalize_homoglyphs(step1)
    if had_homoglyph:
        techniques.append("homoglyph")

    # 3. URL decoding
    url_segments = _decode_url(normalized)
    if url_segments:
        techniques.append("url_encoding")
        decoded_segments.extend(url_segments)

    # 4. Base64 decoding
    b64_segments = _decode_base64(normalized)
    if b64_segments:
        techniques.append("base64")
        decoded_segments.extend(b64_segments)

    # 5. Hex decoding
    hex_segments = _decode_hex(normalized)
    if hex_segments:
        techniques.append("hex_encoding")
        decoded_segments.extend(hex_segments)

    # 6. ROT13 detection
    rot_segments = _decode_rot13(normalized)
    if rot_segments:
        techniques.append("rot13")
        decoded_segments.extend(rot_segments)

    # 7. Leetspeak normalization
    leet_segments = _decode_leetspeak(normalized)
    if leet_segments:
        techniques.append("leetspeak")
        decoded_segments.extend(leet_segments)

    # 8. Character spacing collapse
    spaced_segments = _decode_spaced_letters(normalized)
    if spaced_segments:
        techniques.append("character_spacing")
        decoded_segments.extend(spaced_segments)

    # Deduplicate decoded segments preserving order
    unique_segments: list[str] = []
    seen_seg: set[str] = {normalized}
    for seg in decoded_segments:
        if seg and seg not in seen_seg:
            seen_seg.add(seg)
            unique_segments.append(seg)

    combined = normalized if not unique_segments else normalized + "\n" + "\n".join(unique_segments)

    return {
        "normalized": normalized,
        "decoded_segments": unique_segments,
        "techniques_detected": techniques,
        "combined_text": combined,
    }
