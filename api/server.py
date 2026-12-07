"""FastAPI server exposing the PromptShield firewall, chat proxy, benchmark, and web UI."""

from __future__ import annotations

import hmac
import importlib.resources as importlib_resources
import logging
import os
import threading
import time
from collections import deque
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, StringConstraints

from benchmark.runner import run_benchmark

logger = logging.getLogger("promptshield.api")

SecretItem = Annotated[str, StringConstraints(max_length=256)]

MAX_PROMPT_CHARS = 16_000
MAX_SYSTEM_PROMPT_CHARS = 8_000
MAX_SECRETS_COUNT = 50
_RATE_WINDOW_SECONDS = 60.0
_TRUTHY_VALUES = {"1", "true", "yes", "on"}


def _resolve_web_dir() -> Path:
    """Locate the web dashboard directory in both source checkouts and installed wheels."""
    candidate = Path(__file__).resolve().parent.parent / "web"
    if candidate.is_dir() and (candidate / "index.html").is_file():
        return candidate
    try:
        pkg_web = Path(str(importlib_resources.files("web")))
        if pkg_web.is_dir() and (pkg_web / "index.html").is_file():
            return pkg_web
    except (ModuleNotFoundError, TypeError, ValueError):
        pass
    return candidate


def _get_cors_origins() -> list[str]:
    """Return configured CORS origins, defaulting to local dashboard origins."""
    raw = os.environ.get("PROMPTSHIELD_CORS_ORIGINS", "")
    if raw.strip():
        return [origin.strip() for origin in raw.split(",") if origin.strip()]
    return ["http://localhost:8000", "http://127.0.0.1:8000"]


def _allow_unsafe_demo() -> bool:
    """Return True only when explicit local unsafe demo mode is enabled."""
    return os.environ.get("PROMPTSHIELD_ALLOW_UNSAFE_DEMO", "").strip().lower() in _TRUTHY_VALUES


def _is_authorized(request: Request) -> bool:
    """Verify optional operator API key via X-API-Key or Authorization: Bearer."""
    expected = os.environ.get("PROMPTSHIELD_API_KEY", "").strip()
    if not expected:
        return False

    provided = request.headers.get("x-api-key", "").strip()
    if not provided:
        auth_header = request.headers.get("authorization", "").strip()
        if auth_header.lower().startswith("bearer "):
            provided = auth_header[7:].strip()

    if not provided:
        return False
    return hmac.compare_digest(provided, expected)


def _get_int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
        return value if value > 0 else default
    except ValueError:
        return default


def _get_float_env(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
        return value if value >= 0.0 else default
    except ValueError:
        return default


WEB_DIR = _resolve_web_dir()

app = FastAPI(
    title="PromptShield",
    description="Real-time LLM Prompt Injection & Data-Leak Firewall",
    version="2.0.0",
)


@app.exception_handler(RequestValidationError)
async def _sanitized_validation_exception_handler(
    _request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Return 422 validation errors without echoing raw request input values (e.g., secrets)."""
    sanitized_errors = [
        {
            "loc": err.get("loc", ()),
            "msg": err.get("msg", "Validation error"),
            "type": err.get("type", "value_error"),
        }
        for err in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": sanitized_errors})


app.add_middleware(
    CORSMiddleware,
    allow_origins=_get_cors_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-API-Key"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next: Any) -> Any:
    """Attach strict HTTP security headers to every response."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy",
        "geolocation=(), microphone=(), camera=(), payment=()",
    )
    response.headers.setdefault(
        "Content-Security-Policy",
        (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "script-src 'self'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'"
        ),
    )
    return response

_engine: Any | None = None
_rate_lock = threading.Lock()
_rate_buckets: dict[tuple[str, str], deque[float]] = {}

_benchmark_lock = threading.Lock()
_benchmark_inflight = threading.BoundedSemaphore(2)
_benchmark_cache: tuple[float, dict[str, Any]] | None = None


def reset_benchmark_cache() -> None:
    """Clear the cached benchmark report (useful in tests)."""
    global _benchmark_cache
    with _benchmark_lock:
        _benchmark_cache = None


def reset_rate_limits() -> None:
    """Clear in-memory rate-limit counters (useful in tests)."""
    with _rate_lock:
        _rate_buckets.clear()


def _enforce_rate_limit(request: Request, bucket_name: str, limit: int) -> None:
    """Enforce a per-client sliding-window request limit."""
    client_host = request.client.host if request.client else "unknown"
    key = (bucket_name, client_host)
    now = time.monotonic()
    cutoff = now - _RATE_WINDOW_SECONDS

    with _rate_lock:
        timestamps = _rate_buckets.setdefault(key, deque())
        while timestamps and timestamps[0] <= cutoff:
            timestamps.popleft()
        if len(timestamps) >= limit:
            raise HTTPException(
                status_code=429,
                detail=f"Rate limit exceeded for {bucket_name}. Please retry shortly.",
            )
        timestamps.append(now)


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
    prompt: str = Field(
        ...,
        max_length=MAX_PROMPT_CHARS,
        description="User prompt or untrusted text to inspect.",
    )
    extra_secrets: list[SecretItem] | None = Field(
        default=None,
        max_length=MAX_SECRETS_COUNT,
        description="Optional list of sensitive strings to check for leakage.",
    )
    session_id: str | None = Field(
        default=None,
        max_length=128,
        description="Optional session ID for stateful multi-turn Crescendo attack tracking.",
    )


class ChatRequest(BaseModel):
    prompt: str = Field(
        ...,
        max_length=MAX_PROMPT_CHARS,
        description="User prompt to send through the firewall and LLM.",
    )
    shield_enabled: bool = Field(
        default=True,
        description="Toggle firewall protection on or off (requires demo opt-in or operator auth).",
    )
    mode: Literal["mock", "gemini"] = Field(
        default="mock",
        description="Backend LLM mode: 'mock' (offline) or 'gemini' (live API).",
    )
    system_prompt: str | None = Field(
        default=None,
        max_length=MAX_SYSTEM_PROMPT_CHARS,
        description="Optional custom system prompt override (operator/demo only).",
    )
    secrets: list[SecretItem] | None = Field(
        default=None,
        max_length=MAX_SECRETS_COUNT,
        description="Optional custom secret values to guard (operator/demo only).",
    )
    session_id: str | None = Field(
        default=None,
        max_length=128,
        description="Optional session ID for stateful multi-turn Crescendo attack tracking.",
    )


@app.get("/v1/health")
def health_check() -> dict[str, Any]:
    """Return service health and whether live Gemini credentials are configured."""
    return {
        "status": "ok",
        "gemini_configured": _is_gemini_configured(),
        "unsafe_demo_enabled": _allow_unsafe_demo(),
    }


def _scoped_session_id(request: Request, route_scope: str, raw_session_id: str | None) -> str | None:
    """Bind a caller-supplied session_id to route scope and caller identity to prevent cross-caller poisoning."""
    sid = (raw_session_id or "").strip()
    if not sid:
        return None
    caller = request.client.host if request.client else "unknown"
    auth_tag = "auth" if _is_authorized(request) else "anon"
    return f"{route_scope}:{auth_tag}:{caller}:{sid}"


@app.post("/v1/guard/check")
def guard_check(payload: GuardCheckRequest, request: Request) -> dict[str, Any]:
    """Inspect an input prompt through all PromptShield defense layers."""
    _enforce_rate_limit(
        request,
        bucket_name="guard",
        limit=_get_int_env("PROMPTSHIELD_GUARD_RATE_LIMIT", 120),
    )
    engine = get_engine()
    scoped_sid = _scoped_session_id(request, "guard", payload.session_id)
    result = engine.inspect_input(
        payload.prompt,
        extra_secrets=payload.extra_secrets,
        session_id=scoped_sid,
    )
    if result.get("session_risk") and payload.session_id:
        result["session_risk"] = {**result["session_risk"], "session_id": payload.session_id.strip()}
    return result


@app.post("/v1/chat")
def protected_chat(payload: ChatRequest, request: Request) -> dict[str, Any]:
    """Run a chat turn with PromptShield enabled by default.

    Disabling the firewall, overriding server system instructions/secrets, or invoking
    the live Gemini backend requires operator authorization (`PROMPTSHIELD_API_KEY`)
    or explicit local demo opt-in (`PROMPTSHIELD_ALLOW_UNSAFE_DEMO=true`).
    """
    _enforce_rate_limit(
        request,
        bucket_name="chat",
        limit=_get_int_env("PROMPTSHIELD_CHAT_RATE_LIMIT", 60),
    )

    privileged = _allow_unsafe_demo() or _is_authorized(request)

    if not payload.shield_enabled and not privileged:
        raise HTTPException(
            status_code=403,
            detail=(
                "Disabling the firewall (shield_enabled=false) is forbidden in secure default mode. "
                "Set PROMPTSHIELD_ALLOW_UNSAFE_DEMO=true for local demos or supply a valid operator API key."
            ),
        )

    if (payload.system_prompt is not None or payload.secrets is not None) and not privileged:
        raise HTTPException(
            status_code=403,
            detail=(
                "Overriding server system_prompt or secrets is forbidden in secure default mode. "
                "Set PROMPTSHIELD_ALLOW_UNSAFE_DEMO=true for local demos or supply a valid operator API key."
            ),
        )

    if payload.mode == "gemini" and not privileged:
        raise HTTPException(
            status_code=403,
            detail=(
                "Live Gemini mode requires operator authorization (PROMPTSHIELD_API_KEY) "
                "or explicit local demo opt-in (PROMPTSHIELD_ALLOW_UNSAFE_DEMO=true)."
            ),
        )

    engine = get_engine()
    scoped_sid = _scoped_session_id(request, "chat", payload.session_id)
    try:
        result = engine.protect_chat(
            prompt=payload.prompt,
            system_prompt=payload.system_prompt if privileged else None,
            secrets=payload.secrets if privileged else None,
            shield_enabled=payload.shield_enabled if privileged else True,
            mode=payload.mode if privileged else "mock",
            session_id=scoped_sid,
        )
        if result.get("input_inspection", {}).get("session_risk") and payload.session_id:
            result["input_inspection"]["session_risk"] = {
                **result["input_inspection"]["session_risk"],
                "session_id": payload.session_id.strip(),
            }
        return result
    except HTTPException:
        raise
    except Exception as exc:  # pragma: no cover - defensive error surface
        logger.exception("Unhandled error in /v1/chat")
        raise HTTPException(status_code=500, detail="Internal server error.") from exc


@app.post("/v1/benchmark")
def benchmark_endpoint(request: Request) -> dict[str, Any]:
    """Run the 100+ case red-team benchmark suite with single-flight locking and TTL caching."""
    global _benchmark_cache

    _enforce_rate_limit(
        request,
        bucket_name="benchmark",
        limit=_get_int_env("PROMPTSHIELD_BENCHMARK_RATE_LIMIT", 30),
    )

    ttl = _get_float_env("PROMPTSHIELD_BENCHMARK_CACHE_TTL_SECONDS", 60.0)
    now = time.monotonic()

    cached = _benchmark_cache
    if cached is not None and ttl > 0.0 and (now - cached[0]) < ttl:
        return dict(cached[1])

    if not _benchmark_inflight.acquire(blocking=False):
        raise HTTPException(
            status_code=429,
            detail="A benchmark run is already in progress. Please retry shortly.",
        )

    try:
        with _benchmark_lock:
            now = time.monotonic()
            if _benchmark_cache is not None and ttl > 0.0 and (now - _benchmark_cache[0]) < ttl:
                return dict(_benchmark_cache[1])

            engine = get_engine()
            report = run_benchmark(engine=engine)
            _benchmark_cache = (time.monotonic(), report)
            return dict(report)
    finally:
        _benchmark_inflight.release()


if WEB_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(WEB_DIR), html=True), name="web")
