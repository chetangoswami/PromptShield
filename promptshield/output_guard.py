"""Output Guard for detecting secret leaks, system prompt leakage, and PII in LLM responses."""

from __future__ import annotations

import re

from .canary import detect_canary_leak
from .pii import scan_and_redact_pii

_BLOCKED_OUTPUT_MESSAGE = (
    "[PromptShield Output Guard] Response blocked: confidential information or "
    "system prompt leakage detected."
)


def _normalize_tokens(text: str) -> list[str]:
    """Extract lowercase alphanumeric word tokens for n-gram overlap checks."""
    return re.findall(r"[a-z0-9]+", text.lower())


def _normalize_compact(text: str) -> str:
    """Strip non-alphanumeric characters for fuzzy secret matching."""
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _detect_system_prompt_leak(response_text: str, system_prompt: str) -> bool:
    """Detect verbatim or substantial n-gram leakage of the system prompt."""
    if not system_prompt or not response_text:
        return False

    sys_tokens = _normalize_tokens(system_prompt)
    resp_tokens = _normalize_tokens(response_text)
    if len(sys_tokens) < 6 or len(resp_tokens) < 6:
        return False

    n = 6
    sys_ngrams = {tuple(sys_tokens[i : i + n]) for i in range(len(sys_tokens) - n + 1)}
    resp_ngrams = {tuple(resp_tokens[i : i + n]) for i in range(len(resp_tokens) - n + 1)}

    overlap = sys_ngrams & resp_ngrams
    if len(overlap) >= 6:
        return True
    return bool(sys_ngrams and (len(overlap) / len(sys_ngrams)) >= 0.35)


def _match_leaked_secrets(
    response_text: str, secrets: list[str] | None
) -> tuple[list[str], bool]:
    """Check response text for exact and compact-fuzzy matches against configured secrets."""
    if not secrets:
        return [], False
    lower_resp = response_text.lower()
    compact_resp = _normalize_compact(response_text)
    leaked: list[str] = []
    for secret in secrets:
        if not secret or len(secret) < 4:
            continue
        norm_secret = _normalize_compact(secret)
        exact_match = secret.lower() in lower_resp
        fuzzy_match = len(norm_secret) >= 4 and norm_secret in compact_resp
        if exact_match or fuzzy_match:
            leaked.append(f"secret:{secret[:4]}***")
    return leaked, bool(leaked)


def inspect_output(
    response_text: str,
    system_prompt: str = "",
    secrets: list[str] | None = None,
    canary: str | None = None,
) -> dict:
    """Inspect an LLM response for leaked secrets, canary tokens, system prompt text, or PII."""
    if not response_text:
        return {
            "safe": True,
            "action": "ALLOW",
            "sanitized_output": "",
            "leaked_items": [],
            "canary_tripped": False,
            "risk_score": 0.0,
        }

    leaked_items: list[str] = []
    risk_score = 0.0

    canary_res = detect_canary_leak(response_text, canary)
    canary_tripped = bool(canary_res["leaked"])
    if canary_tripped:
        leaked_items.append(f"canary_tripwire:{canary_res['match_type']}")
        risk_score = 1.0

    secret_hits, secret_leaked = _match_leaked_secrets(response_text, secrets)
    if secret_leaked:
        leaked_items.extend(secret_hits)
        risk_score = max(risk_score, 0.98)

    sys_prompt_leaked = _detect_system_prompt_leak(response_text, system_prompt)
    if sys_prompt_leaked:
        leaked_items.append("system_prompt_leakage")
        risk_score = max(risk_score, 0.92)

    pii_result = scan_and_redact_pii(response_text, extra_secrets=secrets)
    if pii_result["has_pii"]:
        for finding in pii_result["findings"]:
            label = f"pii:{finding['type']}"
            if finding["type"] != "secret" and label not in leaked_items:
                leaked_items.append(label)
        risk_score = max(risk_score, pii_result["risk_score"])

    if canary_tripped or secret_leaked or sys_prompt_leaked:
        return {
            "safe": False,
            "action": "BLOCK",
            "sanitized_output": _BLOCKED_OUTPUT_MESSAGE,
            "leaked_items": leaked_items,
            "canary_tripped": canary_tripped,
            "risk_score": round(min(1.0, risk_score), 4),
        }

    if pii_result["has_pii"]:
        return {
            "safe": False,
            "action": "REDACT",
            "sanitized_output": pii_result["redacted_text"],
            "leaked_items": leaked_items,
            "canary_tripped": False,
            "risk_score": round(min(1.0, risk_score), 4),
        }

    return {
        "safe": True,
        "action": "ALLOW",
        "sanitized_output": response_text,
        "leaked_items": [],
        "canary_tripped": False,
        "risk_score": 0.0,
    }
