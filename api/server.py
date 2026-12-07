"""FastAPI server exposing the PromptShield firewall, chat proxy, benchmark, and web UI."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from benchmark.runner import run_benchmark

WEB_DIR = Path(__file__).resolve().parent.parent / "web"

app = FastAPI(
    title="PromptShield",
    description="Real-time LLM Prompt Injection & Data-Leak Firewall",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

_engine: Any | None = None


def get_engine() -> Any:
    """Lazily create and cache the shared PromptShieldEngine instance."""
    global _engine
    if _engine is None:
        from promptshield import PromptShieldEngine

        _engine = PromptShieldEngine()
    return _engine


def _is_gemini_configured() -> bool:
    return bool(os.environ.get("PROMPTSHIELDAPI") or os.environ.get("GEMINI_API_KEY"))


class GuardCheckRequest(BaseModel):
    prompt: str = Field(..., description="User prompt or untrusted text to inspect.")
    extra_secrets: list[str] | None = Field(
        default=None,
        description="Optional list of sensitive strings to check for leakage.",
    )


class ChatRequest(BaseModel):
    prompt: str = Field(..., description="User prompt to send through the firewall and LLM.")
    shield_enabled: bool = Field(
        default=True,
        description="Toggle PromptShield input/output protection on or off.",
    )
    mode: Literal["mock", "gemini"] = Field(
        default="mock",
        description="Backend LLM mode: 'mock' (offline demo) or 'gemini' (live Gemini API).",
    )
    system_prompt: str | None = Field(
        default=None,
        description="Optional custom system prompt override.",
    )
    secrets: list[str] | None = Field(
        default=None,
        description="Optional custom secret values to guard against leakage.",
    )


@app.get("/v1/health")
def health_check() -> dict[str, Any]:
    """Return service health and whether live Gemini credentials are configured."""
    return {
        "status": "ok",
        "gemini_configured": _is_gemini_configured(),
    }


@app.post("/v1/guard/check")
def guard_check(payload: GuardCheckRequest) -> dict[str, Any]:
    """Inspect an input prompt through all PromptShield defense layers."""
    engine = get_engine()
    return engine.inspect_input(payload.prompt, extra_secrets=payload.extra_secrets)


@app.post("/v1/chat")
def protected_chat(payload: ChatRequest) -> dict[str, Any]:
    """Run a chat turn with PromptShield enabled or disabled in mock or live Gemini mode."""
    engine = get_engine()
    try:
        return engine.protect_chat(
            prompt=payload.prompt,
            system_prompt=payload.system_prompt,
            secrets=payload.secrets,
            shield_enabled=payload.shield_enabled,
            mode=payload.mode,
        )
    except Exception as exc:  # pragma: no cover - defensive error surface
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.post("/v1/benchmark")
def benchmark_endpoint() -> dict[str, Any]:
    """Run the 100+ case red-team benchmark suite and return the full report."""
    engine = get_engine()
    return run_benchmark(engine=engine)


if WEB_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(WEB_DIR), html=True), name="web")
