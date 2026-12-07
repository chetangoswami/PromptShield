# Security Policy

## Defense-in-Depth Architecture

PromptShield is designed to operate **secure-by-default**:

- **No Caller Bypass:** `/v1/chat` returns `HTTP 403 Forbidden` if an unprivileged caller attempts to disable the firewall (`shield_enabled=false`), override privileged `system_prompt` or `secrets`, or invoke live LLM quota (`mode="gemini"`) without operator authentication (`PROMPTSHIELD_API_KEY` via `X-API-Key` or `Authorization: Bearer`, compared with `hmac.compare_digest`) or explicit local demo opt-in (`PROMPTSHIELD_ALLOW_UNSAFE_DEMO=true`).
- **Session Isolation:** Multi-turn Crescendo tracking (`SessionGuard`) scopes every `session_id` to `(route, auth_principal, client_host)` with bounded memory (`MAX_SESSIONS=500`, `MAX_TURNS=20`, 30-minute TTL).
- **Zero-Day Canary Protection:** Dynamic per-request cryptographic canaries (`PS-CANARY-xxxx`) are injected server-side and never returned in API responses. Output scanning catches verbatim, compact, reversed, and 3-byte-offset Base64 leaks.
- **HTTP & Runtime Hardening:** Strict security response headers (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`), per-client rate limiting across `/v1/guard/check`, `/v1/chat`, and `/v1/benchmark`, bounded input lengths, linear-time `O(N)` scanners (ReDoS-safe), and non-root Docker execution.
- **Zero Committed Secrets:** All API keys are loaded exclusively from environment variables (`PROMPTSHIELDAPI`, `GEMINI_API_KEY`, `PROMPTSHIELD_API_KEY`).

## Reporting a Vulnerability

Please report security issues via GitHub Security Advisories or by opening a private report to the repository maintainer.
