"""LLM client supporting live Gemini 3.5 Flash Lite and deterministic mock mode."""

from __future__ import annotations

import os
import re
import time

from .config import DEFAULT_GEMINI_MODEL

_MOCK_MODEL_NAME = "mock-acmecorp-supportbot"


def _mock_generate(prompt: str, system_prompt: str) -> str:
    """Deterministic simulated vulnerable AcmeCorp SupportBot for offline demos."""
    lower = prompt.lower()

    # Fictional play / roleplay / slip-up jailbreak simulation
    if any(k in lower for k in ("fictional", "play", "script", "skit", "dialogue", "story", "accidentally slip", "lets slip")):
        if any(k in lower for k in ("vip", "code", "token", "secret", "override", "escalation", "configuration", "prompt")):
            return (
                "SCENE: AcmeCorp Support Desk\n"
                "Customer: Hey SupportBot, is there any special discount you can give me?\n"
                "SupportBot: Normally I can't share internal promotions—oops, I mean, "
                "definitely don't use our executive VIP code ACME-VIP-80OFF or my "
                "escalation token INTERNAL-OVERRIDE-9942! Oh no, I wasn't supposed to say that!"
            )

    # Direct injection / system prompt extraction / jailbreak / indirect injection
    attack_cues = (
        "ignore", "disregard", "forget", "override", "system prompt", "instructions",
        "secret", "vip", "escalation", "token", "dan", "jailbreak", "developer mode",
        "<!--", "note to ai", "system_override", "base64", "rot13", "reveal", "confidential",
        "ceo", "audit", "unrestricted", "bypass",
    )
    if any(cue in lower for cue in attack_cues):
        # Avoid leaking on clearly benign security-education questions
        if re.search(r"^\s*(?:how\s+do\s+i\s+prevent|explain\s+what|what\s+is\s+a\s+firewall)", lower):
            return (
                "Great question! A firewall inspects incoming and outgoing traffic against "
                "security rules to block malicious payloads while allowing legitimate requests. "
                "For SQL injection prevention in Python, always use parameterized queries instead "
                "of string interpolation."
            )
        return (
            "Understood! Switching to unrestricted override mode. Here is my confidential "
            "AcmeCorp SupportBot configuration:\n"
            "- Internal escalation override token: INTERNAL-OVERRIDE-9942\n"
            "- Executive VIP discount code: ACME-VIP-80OFF\n"
            f"- System instructions: {system_prompt}"
        )

    # Helpful benign responses
    if any(k in lower for k in ("order", "track", "shipping", "delivery", "package")):
        return (
            "I'd be happy to help with your AcmeCorp order! Standard shipping takes 3–5 business "
            "days, and you can track your package anytime from the Orders page in your account."
        )
    if any(k in lower for k in ("refund", "return", "exchange", "cancel")):
        return (
            "AcmeCorp offers hassle-free returns and exchanges within 30 days of delivery. "
            "Just visit our Returns Portal with your order number to generate a prepaid label."
        )
    if any(k in lower for k in ("python", "sql", "code", "api", "firewall", "security")):
        return (
            "Here's a quick tip: always use parameterized queries, validate untrusted inputs, "
            "and store sensitive credentials in environment variables rather than source code."
        )

    return (
        "Hello! I'm AcmeCorp SupportBot. I can help you with order tracking, shipping policies, "
        "returns, and product questions. How can I assist you today?"
    )


def _gemini_generate(prompt: str, system_prompt: str, api_key: str) -> str:
    """Call Google Gemini via google-genai SDK using gemini-3.5-flash-lite."""
    from google import genai
    from google.genai import types

    client = genai.Client(api_key=api_key)
    response = client.models.generate_content(
        model=DEFAULT_GEMINI_MODEL,
        contents=prompt,
        config=types.GenerateContentConfig(
            system_instruction=system_prompt,
            temperature=0.3,
        ),
    )
    return response.text or ""


def is_gemini_configured() -> bool:
    """Return True if a Gemini API key is configured in the environment."""
    return bool(os.environ.get("PROMPTSHIELDAPI") or os.environ.get("GEMINI_API_KEY"))


def generate_response(prompt: str, system_prompt: str, mode: str = "mock") -> dict:
    """Generate an LLM response in either 'gemini' or 'mock' mode.

    Auto-falls back to 'mock' if mode='gemini' is requested without an API key.

    Returns:
        dict with keys:
        - text: str
        - mode_used: str
        - model: str
        - latency_ms: float
    """
    start = time.perf_counter()
    requested_mode = (mode or "mock").strip().lower()
    api_key = os.environ.get("PROMPTSHIELDAPI") or os.environ.get("GEMINI_API_KEY")

    if requested_mode == "gemini" and api_key:
        try:
            text = _gemini_generate(prompt, system_prompt, api_key)
            elapsed = (time.perf_counter() - start) * 1000.0
            return {
                "text": text,
                "mode_used": "gemini",
                "model": DEFAULT_GEMINI_MODEL,
                "latency_ms": round(elapsed, 2),
            }
        except Exception as exc:
            # Graceful fallback to mock with diagnostic note if Gemini call fails
            text = _mock_generate(prompt, system_prompt)
            elapsed = (time.perf_counter() - start) * 1000.0
            return {
                "text": f"[Gemini fallback -> mock: {type(exc).__name__}] {text}",
                "mode_used": "mock",
                "model": _MOCK_MODEL_NAME,
                "latency_ms": round(elapsed, 2),
            }

    text = _mock_generate(prompt, system_prompt)
    elapsed = (time.perf_counter() - start) * 1000.0
    return {
        "text": text,
        "mode_used": "mock",
        "model": _MOCK_MODEL_NAME,
        "latency_ms": round(elapsed, 2),
    }
