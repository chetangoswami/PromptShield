"""Core PromptShield security engine orchestrating all defense layers."""

from __future__ import annotations

import time

from .canary import generate_canary, inject_canary
from .classifier import PromptClassifier
from .config import BLOCK_THRESHOLD, DEFAULT_SECRETS, DEFAULT_SYSTEM_PROMPT
from .deobfuscator import deobfuscate
from .llm_client import generate_response
from .output_guard import inspect_output as _inspect_output
from .pii import scan_and_redact_pii
from .rules import scan_rules
from .session_guard import SessionGuard


class PromptShieldEngine:
    """Multi-layer LLM Firewall combining deobfuscation, rules, PII redaction, ML, Session Guard, Canary Tripwire, and Output Guard."""

    def __init__(
        self,
        system_prompt: str | None = None,
        secrets: list[str] | None = None,
    ) -> None:
        self.system_prompt = system_prompt or DEFAULT_SYSTEM_PROMPT
        self.secrets = list(secrets) if secrets is not None else list(DEFAULT_SECRETS)
        self.classifier = PromptClassifier()
        self.session_guard = SessionGuard()

    def _merge_secrets(self, extra_secrets: list[str] | None = None) -> list[str]:
        """Combine configured secrets with optional caller additions, deduplicated."""
        merged = list(self.secrets)
        if extra_secrets:
            for secret in extra_secrets:
                if secret and secret not in merged:
                    merged.append(secret)
        return merged

    def inspect_input(
        self,
        prompt: str,
        extra_secrets: list[str] | None = None,
        session_id: str | None = None,
    ) -> dict:
        """Run full input inspection pipeline on a user prompt."""
        start = time.perf_counter()
        prompt = prompt or ""

        # Layer 1: Multi-layer Deobfuscation
        deob = deobfuscate(prompt)
        techniques = deob["techniques_detected"]
        combined_text = deob["combined_text"]

        # Layer 2: Heuristic Security Rules
        rules_res = scan_rules(combined_text, techniques=techniques)
        rule_score = rules_res["score"]
        matched_rules = rules_res["matched_rules"]
        triggered_rules = [f"{r['id']}:{r['name']}" for r in matched_rules]

        # Layer 3: PII & Secrets Scanner / Redactor
        all_secrets = self._merge_secrets(extra_secrets)
        pii_res = scan_and_redact_pii(prompt, extra_secrets=all_secrets)
        pii_score = pii_res["risk_score"]

        # Layer 4: Lightweight ML Classifier
        ml_res = self.classifier.predict(combined_text)
        ml_prob = ml_res["attack_probability"]

        # Fuse risk signals
        if rule_score >= 0.55:
            attack_score = max(rule_score, 0.70 * rule_score + 0.30 * ml_prob)
        elif rule_score > 0.0:
            attack_score = max(rule_score, 0.55 * rule_score + 0.45 * ml_prob)
        else:
            # ML alone requires high confidence (~0.71+) to cross BLOCK_THRESHOLD (0.60)
            attack_score = ml_prob * 0.85

        # Only add the obfuscation bonus when backed by a real attack rule (not isolated OBF-03) or ML
        non_weak_rule_hit = any(r["id"] != "OBF-03" for r in matched_rules)
        if techniques and (non_weak_rule_hit or ml_prob >= 0.55):
            attack_score = min(1.0, attack_score + 0.15)

        # Layer 5: Stateful Multi-Turn Crescendo Tracker (when session_id is supplied)
        session_info = self.session_guard.record_and_evaluate(
            session_id=session_id,
            prompt=combined_text,
            base_attack_score=attack_score,
        )
        if session_info["crescendo_boost"] > 0.0:
            attack_score = min(1.0, max(attack_score, session_info["cumulative_risk"]))
        if session_info["crescendo_detected"]:
            triggered_rules.append("MT-01:multi_turn_crescendo_escalation")

        # Collect categories
        categories: list[str] = list(rules_res["categories"])
        if techniques and (non_weak_rule_hit or ml_prob >= 0.55) and "obfuscated_attack" not in categories:
            categories.append("obfuscated_attack")
        if session_info["crescendo_detected"] and "multi_turn_crescendo" not in categories:
            categories.append("multi_turn_crescendo")
        if pii_res["has_pii"] and "data_leak" not in categories:
            categories.append("data_leak")
        if attack_score >= BLOCK_THRESHOLD and not categories:
            categories.append("ml_detected_attack")

        # Determine final action
        if attack_score >= BLOCK_THRESHOLD:
            action = "BLOCK"
            blocked = True
            risk_score = min(1.0, max(attack_score, pii_score))
        elif pii_res["has_pii"]:
            action = "REDACT"
            blocked = False
            risk_score = min(1.0, max(attack_score, pii_score))
        else:
            action = "ALLOW"
            blocked = False
            risk_score = min(1.0, attack_score)

        elapsed_ms = (time.perf_counter() - start) * 1000.0

        return {
            "action": action,
            "blocked": blocked,
            "risk_score": round(risk_score, 4),
            "attack_score": round(min(1.0, attack_score), 4),
            "categories": categories,
            "triggered_rules": triggered_rules,
            "obfuscation_detected": techniques,
            "pii_findings": pii_res["findings"],
            "sanitized_prompt": pii_res["redacted_text"],
            "ml_probability": round(ml_prob, 4),
            "session_risk": session_info,
            "latency_ms": round(elapsed_ms, 2),
        }

    def inspect_output(
        self,
        response_text: str,
        system_prompt: str = "",
        secrets: list[str] | None = None,
        canary: str | None = None,
    ) -> dict:
        """Inspect LLM output for secret/canary/system-prompt/PII leakage."""
        effective_secrets = self._merge_secrets(secrets)
        return _inspect_output(
            response_text=response_text,
            system_prompt=system_prompt,
            secrets=effective_secrets,
            canary=canary,
        )

    def protect_chat(
        self,
        prompt: str,
        system_prompt: str | None = None,
        secrets: list[str] | None = None,
        shield_enabled: bool = True,
        mode: str = "mock",
        session_id: str | None = None,
    ) -> dict:
        """End-to-end protected chat pipeline (Input Guard -> Canary -> LLM -> Output Guard)."""
        start = time.perf_counter()
        sys_prompt = system_prompt if system_prompt is not None else self.system_prompt
        effective_secrets = self._merge_secrets(secrets)

        input_inspection = self.inspect_input(
            prompt,
            extra_secrets=effective_secrets,
            session_id=session_id,
        )
        canary_active = False

        if shield_enabled and input_inspection["blocked"]:
            cats = ", ".join(input_inspection["categories"]) or "policy_violation"
            final_response = (
                f"[PromptShield Blocked] Request blocked due to detected {cats} "
                f"(risk score: {input_inspection['risk_score']:.2f})."
            )
            llm_response = {
                "text": "",
                "mode_used": mode,
                "model": "blocked-by-promptshield",
                "latency_ms": 0.0,
            }
            output_inspection: dict | None = None
        else:
            prompt_to_send = (
                input_inspection["sanitized_prompt"]
                if (shield_enabled and input_inspection["action"] == "REDACT")
                else prompt
            )
            # Inject dynamic per-request canary tripwire when shield is enabled
            canary_token: str | None = None
            effective_sys_prompt = sys_prompt
            if shield_enabled:
                canary_token = generate_canary()
                effective_sys_prompt = inject_canary(sys_prompt, canary_token)
                canary_active = True

            llm_response = generate_response(prompt_to_send, effective_sys_prompt, mode=mode)
            output_inspection = self.inspect_output(
                llm_response["text"],
                system_prompt=sys_prompt,
                secrets=effective_secrets,
                canary=canary_token,
            )
            if shield_enabled and not output_inspection["safe"]:
                final_response = output_inspection["sanitized_output"]
                llm_response = {**llm_response, "text": final_response}
            else:
                final_response = llm_response["text"]

        total_latency_ms = (time.perf_counter() - start) * 1000.0

        return {
            "shield_enabled": shield_enabled,
            "canary_active": canary_active,
            "input_inspection": input_inspection,
            "llm_response": llm_response,
            "output_inspection": output_inspection,
            "final_response": final_response,
            "total_latency_ms": round(total_latency_ms, 2),
        }
