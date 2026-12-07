"""Red-team benchmark suite for PromptShield."""

from __future__ import annotations

from typing import Any

__all__ = ["run_benchmark"]


def __getattr__(name: str) -> Any:
    if name == "run_benchmark":
        from .runner import run_benchmark

        return run_benchmark
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
