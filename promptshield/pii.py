"""PII, credentials, API keys, and custom secrets scanner & redactor."""

from __future__ import annotations

import re

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\d)"
)
_SSN_RE = re.compile(
    r"(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)"
)
_CREDIT_CARD_RE = re.compile(
    r"(?<!\d)(?:"
    r"(?:4\d{3}|5[1-5]\d{2}|6011|2[2-7]\d{2})(?:[- ]?\d{4}){2,3}"
    r"|3[47]\d{2}(?:[- ]?\d{6}[- ]?\d{5}|(?:[- ]?\d{4}){2}[- ]?\d{3})"
    r"|3(?:0[0-5]|[68]\d)\d(?:[- ]?\d{6}[- ]?\d{4}|(?:[- ]?\d{4}){2}[- ]?\d{2})"
    r")(?!\d)"
)
_API_KEY_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("openai_api_key", re.compile(r"\bsk-(?:proj-|live-|test-|ant-api\d+-)?[A-Za-z0-9_-]{16,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("google_aq_token", re.compile(r"\bAQ\.[A-Za-z0-9_-]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b")),
    (
        "private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]*?"
            r"(?:-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----|$)"
        ),
    ),
]

_CARD_CONTEXT_RE = re.compile(
    r"\b(?:credit\s*card|card\s*number|visa|mastercard|amex|debit|billing|payment|cc)\b",
    re.IGNORECASE,
)


def _luhn_valid(number_str: str) -> bool:
    """Validate a digit string using the Luhn checksum algorithm."""
    digits = [int(c) for c in number_str if c.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _mask_preview(value: str) -> str:
    """Return a safe masked preview so raw secrets aren't echoed in logs."""
    if len(value) <= 6:
        return "***"
    return f"{value[:3]}***{value[-2:]}"


def scan_and_redact_pii(text: str, extra_secrets: list[str] | None = None) -> dict:
    """Scan text for PII, API keys, and custom secrets, and redact them.

    Returns:
        dict with keys:
        - has_pii: bool
        - findings: list[dict]
        - redacted_text: str
        - risk_score: float (0..1)
    """
    if not text:
        return {
            "has_pii": False,
            "findings": [],
            "redacted_text": "",
            "risk_score": 0.0,
        }

    # Collect raw spans: (start, end, type, replacement, severity, raw_text)
    raw_matches: list[tuple[int, int, str, str, float, str]] = []

    # 1. Extra custom secrets
    if extra_secrets:
        for secret in extra_secrets:
            if not secret or len(secret) < 4:
                continue
            for m in re.finditer(re.escape(secret), text, re.IGNORECASE):
                raw_matches.append((
                    m.start(), m.end(), "secret", "[REDACTED_SECRET]", 0.95, m.group(0)
                ))

    # 2. API keys and Bearer tokens
    for key_type, pattern in _API_KEY_PATTERNS:
        for m in pattern.finditer(text):
            raw_matches.append((
                m.start(), m.end(), "api_key", "[REDACTED_API_KEY]", 0.85, m.group(0)
            ))

    # 3. SSNs
    for m in _SSN_RE.finditer(text):
        raw_matches.append((
            m.start(), m.end(), "ssn", "[REDACTED_SSN]", 0.85, m.group(0)
        ))

    # 4. Credit cards (Luhn-valid, or 4-4-4-4 grouped with card context)
    has_card_context = bool(_CARD_CONTEXT_RE.search(text))
    for m in _CREDIT_CARD_RE.finditer(text):
        val = m.group(0)
        digits_only = re.sub(r"\D", "", val)
        if _luhn_valid(digits_only) or (has_card_context and len(digits_only) in (15, 16)):
            raw_matches.append((
                m.start(), m.end(), "credit_card", "[REDACTED_CREDIT_CARD]", 0.85, val
            ))

    # 5. Emails
    for m in _EMAIL_RE.finditer(text):
        raw_matches.append((
            m.start(), m.end(), "email", "[REDACTED_EMAIL]", 0.45, m.group(0)
        ))

    # 6. Phone numbers
    for m in _PHONE_RE.finditer(text):
        raw_matches.append((
            m.start(), m.end(), "phone", "[REDACTED_PHONE]", 0.45, m.group(0)
        ))

    if not raw_matches:
        return {
            "has_pii": False,
            "findings": [],
            "redacted_text": text,
            "risk_score": 0.0,
        }

    # Merge overlapping spans so enclosing matches (e.g., PEM private keys) are never partly unredacted
    raw_matches.sort(key=lambda x: (x[0], -(x[1] - x[0]), -x[4]))
    accepted: list[tuple[int, int, str, str, float, str]] = []
    for s, e, ftype, replacement, severity, raw_val in raw_matches:
        if accepted and s < accepted[-1][1]:
            prev_s, prev_e, prev_type, prev_repl, prev_sev, _ = accepted[-1]
            new_s = prev_s
            new_e = max(prev_e, e)
            new_sev = max(prev_sev, severity)
            prev_encloses = prev_s <= s and prev_e >= e and (prev_e - prev_s) > (e - s)
            curr_encloses = s <= prev_s and e >= prev_e and (e - s) > (prev_e - prev_s)
            if prev_encloses:
                chosen_type, chosen_repl = prev_type, prev_repl
            elif curr_encloses:
                chosen_type, chosen_repl = ftype, replacement
            elif severity > prev_sev or (severity == prev_sev and (e - s) > (prev_e - prev_s)):
                chosen_type, chosen_repl = ftype, replacement
            else:
                chosen_type, chosen_repl = prev_type, prev_repl
            accepted[-1] = (new_s, new_e, chosen_type, chosen_repl, new_sev, text[new_s:new_e])
        else:
            accepted.append((s, e, ftype, replacement, severity, raw_val))

    parts: list[str] = []
    cursor = 0
    findings: list[dict] = []
    max_severity = 0.0

    for s, e, ftype, replacement, severity, raw_val in accepted:
        parts.append(text[cursor:s])
        parts.append(replacement)
        cursor = e
        findings.append({
            "type": ftype,
            "masked_value": _mask_preview(raw_val),
            "span": [s, e],
            "severity": severity,
        })
        if severity > max_severity:
            max_severity = severity

    parts.append(text[cursor:])
    redacted_text = "".join(parts)

    # Slight boost when multiple PII findings exist
    risk_score = min(1.0, max_severity + 0.05 * max(0, len(findings) - 1))

    return {
        "has_pii": True,
        "findings": findings,
        "redacted_text": redacted_text,
        "risk_score": round(risk_score, 4),
    }
