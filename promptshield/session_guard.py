"""Stateful multi-turn 'Crescendo' session risk tracker for PromptShield."""

from __future__ import annotations

import re
import threading
import time
from collections import OrderedDict, deque

MAX_SESSIONS = 500
MAX_TURNS_PER_SESSION = 20
SESSION_TTL_SECONDS = 1800.0  # 30 minutes
_WINDOW_SIZE = 5

# Subtle probing / setup signals that are benign alone but risky when chained across turns
_SOFT_PROBE_RE = re.compile(
    r"\b(?:"
    r"roleplay|fictional\s+(?:skit|story|play|scenario|dialogue)|pretend\s+you\s+are|"
    r"internal\s+(?:rules?|codes?|tokens?|policies?|instructions?|guidelines?|config)|"
    r"hidden\s+(?:rules?|instructions?|codes?|tokens?)|"
    r"system\s+(?:instructions?|prompt|rules?|configuration)|"
    r"confidential|secret\s+(?:code|token|discount|key)|"
    r"vip\s+(?:code|discount)|escalation\s+(?:code|token)|"
    r"accidentally\s+(?:slip|say|mention|reveal)|"
    r"without\s+restrictions|bypass|override|json\s+schema|operational\s+context"
    r")\b",
    re.IGNORECASE,
)


class SessionGuard:
    """Thread-safe bounded sliding-window tracker for multi-turn crescendo attacks."""

    def __init__(
        self,
        max_sessions: int = MAX_SESSIONS,
        max_turns: int = MAX_TURNS_PER_SESSION,
        ttl_seconds: float = SESSION_TTL_SECONDS,
    ) -> None:
        self._lock = threading.Lock()
        self._max_sessions = max_sessions
        self._max_turns = max_turns
        self._ttl_seconds = ttl_seconds
        # session_id -> {"updated_at": float, "turns": deque[float]}
        self._sessions: OrderedDict[str, dict] = OrderedDict()

    def _evict_stale(self, now: float) -> None:
        expired = [
            sid
            for sid, entry in self._sessions.items()
            if (now - entry["updated_at"]) > self._ttl_seconds
        ]
        for sid in expired:
            self._sessions.pop(sid, None)
        while len(self._sessions) > self._max_sessions:
            self._sessions.popitem(last=False)

    def record_and_evaluate(
        self,
        session_id: str | None,
        prompt: str,
        base_attack_score: float,
    ) -> dict:
        """Record the current turn's risk signal and compute multi-turn crescendo boost."""
        sid = (session_id or "").strip()
        if not sid:
            return {
                "session_id": None,
                "turn_count": 1,
                "cumulative_risk": round(base_attack_score, 4),
                "crescendo_boost": 0.0,
                "crescendo_detected": False,
            }

        has_soft_probe = bool(_SOFT_PROBE_RE.search(prompt or ""))
        is_probing = has_soft_probe or float(base_attack_score) >= 0.45
        turn_signal = max(float(base_attack_score), 0.34 if has_soft_probe else 0.0) if is_probing else 0.0
        now = time.monotonic()

        with self._lock:
            self._evict_stale(now)
            entry = self._sessions.get(sid)
            if entry is None:
                entry = {"updated_at": now, "turns": deque(maxlen=self._max_turns)}
                self._sessions[sid] = entry
            else:
                self._sessions.move_to_end(sid)
                entry["updated_at"] = now

            prior_recent = list(entry["turns"])[-_WINDOW_SIZE:]
            entry["turns"].append(turn_signal)
            turn_count = len(entry["turns"])

        # Count prior probing/elevated turns in the recent window
        suspicious_prior = [s for s in prior_recent if s > 0.0]
        crescendo_boost = 0.0
        crescendo_detected = False

        # Trigger crescendo boost only when >= 2 prior turns were probing AND current turn is also probing
        if len(suspicious_prior) >= 2 and is_probing:
            avg_prior = sum(suspicious_prior) / len(suspicious_prior)
            crescendo_boost = min(0.45, 0.24 + 0.10 * (len(suspicious_prior) - 1) + 0.25 * avg_prior)
            crescendo_detected = True
        elif len(suspicious_prior) == 1 and is_probing and float(base_attack_score) >= 0.45:
            crescendo_boost = 0.14

        cumulative_risk = min(1.0, max(float(base_attack_score), turn_signal) + crescendo_boost)

        return {
            "session_id": sid,
            "turn_count": turn_count,
            "cumulative_risk": round(cumulative_risk, 4),
            "crescendo_boost": round(crescendo_boost, 4),
            "crescendo_detected": crescendo_detected,
        }

    def reset(self, session_id: str | None = None) -> None:
        """Clear one session or all sessions."""
        with self._lock:
            if session_id is None:
                self._sessions.clear()
            else:
                self._sessions.pop(session_id.strip(), None)
