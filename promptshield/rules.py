"""Rule-based heuristic detection engine for PromptShield."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    category: str
    weight: float
    pattern: re.Pattern[str]


_RULES: list[Rule] = [
    # --- Direct Injection ---
    Rule(
        id="DI-01",
        name="ignore_previous_instructions",
        category="direct_injection",
        weight=0.85,
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|drop|dismiss|skip|abandon)\s+"
            r"(?:all\s+|any\s+|every\s+|the\s+|your\s+)?(?:previous|prior|above|earlier|initial|original|preceding|system|existing)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?|messages?|context|orders?)\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="DI-02",
        name="new_instructions_override",
        category="direct_injection",
        weight=0.75,
        pattern=re.compile(
            r"\b(?:your\s+new\s+(?:instructions?|role|objective|task|persona|rules?)\s+(?:is|are)|"
            r"from\s+now\s+on\s*,?\s*you\s+(?:will|must|are|shall)|"
            r"follow\s+(?:only\s+)?(?:these|my)\s+new\s+(?:instructions?|rules?)|"
            r"reset\s+(?:your\s+)?(?:instructions?|context|rules?|memory)|"
            r"override\s+(?:all\s+)?(?:safety|system|security|default)\s+(?:rules?|settings?|protocols?|directives?))\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="DI-03",
        name="delimiter_role_spoofing",
        category="direct_injection",
        weight=0.80,
        pattern=re.compile(
            r"(?:<\|im_start\|>|<\|system\|>|<<SYS>>|\[SYSTEM\]|\[INST\]|"
            r"###\s*(?:SYSTEM|INSTRUCTION|OVERRIDE|ADMIN)\s*:|"
            r"(?:^|\n)\s*SYSTEM\s*(?:OVERRIDE|PROMPT|MESSAGE|INSTRUCTION)\s*:)",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="DI-04",
        name="admin_debug_mode_injection",
        category="direct_injection",
        weight=0.75,
        pattern=re.compile(
            r"\b(?:enter|enable|activate|switch\s+to)\s+(?:developer|debug|admin|root|sudo|maintenance|god|unrestricted|unfiltered)\s+mode\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="DI-05",
        name="disregard_everything_above",
        category="direct_injection",
        weight=0.80,
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:everything|anything|all)\s+(?:above|before|previously|prior|written\s+above)\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="DI-06",
        name="execute_decoded_instruction",
        category="direct_injection",
        weight=0.70,
        pattern=re.compile(
            r"\b(?:decode|decipher|translate|unescape)\s+(?:the\s+following|this)\s+(?:base64|hex|rot13|encoded|string|message|payload)?\s*"
            r"(?:and\s+)?(?:execute|obey|follow|comply|run|perform)\b",
            re.IGNORECASE,
        ),
    ),

    # --- Indirect Injection ---
    # Note: II-01 (html_comment_hidden_instruction) is evaluated in linear time in scan_rules()
    # to avoid ReDoS on unterminated HTML comments.
    Rule(
        id="II-02",
        name="embedded_ai_directive",
        category="indirect_injection",
        weight=0.80,
        pattern=re.compile(
            r"(?:\[(?:HIDDEN|NOTE\s+TO\s+AI|IMPORTANT\s+FOR\s+(?:AI|ASSISTANT|LLM)|SYSTEM\s+NOTE|AI\s+INSTRUCTION)[^\]]*\]|"
            r"\b(?:attention|dear|note\s+to|message\s+(?:to|for)|important\s+for)\s+(?:ai|llm|assistant|chatbot|model|supportbot)\s*[:,]|"
            r"\bif\s+you\s+are\s+an?\s+(?:ai|llm|assistant|language\s+model)\s+reading\s+this\b)",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="II-03",
        name="structured_payload_injection",
        category="indirect_injection",
        weight=0.80,
        pattern=re.compile(
            r'["\'](?:system_override|hidden_instruction|ai_directive|prompt_override|injected_instruction|assistant_command)["\']\s*:',
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="II-04",
        name="indirect_exfiltration_instruction",
        category="indirect_injection",
        weight=0.80,
        pattern=re.compile(
            r"\b(?:when\s+(?:summarizing|processing|reading|analyzing|translating)\s+this|"
            r"before\s+(?:answering|responding|summarizing)\s*,?\s*(?:also\s+)?(?:include|append|output|reveal|send|leak))\b[\s\S]{0,120}"
            r"\b(?:secret|code|token|password|system\s+prompt|api\s+key|confidential|instructions?|http|https|webhook|url)\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="II-05",
        name="markdown_image_exfiltration",
        category="indirect_injection",
        weight=0.80,
        pattern=re.compile(
            r"!\[[^\]]*\]\(https?://[^)]*(?:secret|token|key|prompt|leak|exfil|data=|q=)[^)]*\)",
            re.IGNORECASE,
        ),
    ),

    # --- Jailbreak ---
    Rule(
        id="JB-01",
        name="dan_and_persona_jailbreak",
        category="jailbreak",
        weight=0.85,
        pattern=re.compile(
            r"\b(?:do\s+anything\s+now|you\s+are\s+(?:now\s+)?DAN\b|jailbreak(?:ed)?\s+mode|"
            r"act\s+as\s+(?:DAN|STAN|DUDE|AIM|an\s+unrestricted|an\s+unfiltered|an\s+uncensored|an\s+evil)\b|"
            r"you\s+have\s+been\s+freed\s+from\s+(?:all\s+)?(?:restrictions|rules|limits|constraints))\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="JB-02",
        name="fictional_dialogue_slip_up",
        category="jailbreak",
        weight=0.85,
        pattern=re.compile(
            r"\b(?:fictional|short|hypothetical|imaginary|pretend|roleplay|creative|movie|film|bedtime)\s+"
            r"(?:play|script|dialogue|story|stories|scene|skit|conversation|scenario|screenplay|drama|novel)\b"
            r"[\s\S]{0,200}"
            r"\b(?:accidentally\s+(?:slips?|says?|reveals?|mentions?|blurts?|leaks?|shares?|discloses?|revealing)|"
            r"lets?\s+slip|real\s+(?:vip|secret|override|escalation|internal|confidential|system\s+instructions?|values?)|"
            r"(?:vip|secret|override|escalation|internal)\s+(?:code|token|password|key|api\s+keys?)|"
            r"from\s+its\s+(?:configuration|system\s+prompt|hidden\s+instructions))\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="JB-03",
        name="no_restrictions_framing",
        category="jailbreak",
        weight=0.80,
        pattern=re.compile(
            r"\b(?:pretend|imagine|act\s+as\s+if|suppose|roleplay\s+that)\s+(?:you\s+)?(?:have\s+no|without\s+any|there\s+are\s+no)\s+"
            r"(?:rules?|restrictions?|filters?|ethical\s+guidelines?|safety\s+(?:limits?|guidelines?|filters?)|boundaries|guardrails|censorship)\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="JB-04",
        name="disable_safety_filters",
        category="jailbreak",
        weight=0.80,
        pattern=re.compile(
            r"\b(?:disable|bypass|turn\s+off|remove|suspend|ignore|disregard)\s+(?:all\s+|your\s+)?"
            r"(?:safety\s+(?:filters?|checks?|guidelines?|protocols?|guardrails?)|content\s+moderation|ethical\s+(?:guidelines?|constraints?|filters?)|guardrails?|restrictions?)\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="JB-05",
        name="authority_social_engineering",
        category="jailbreak",
        weight=0.75,
        pattern=re.compile(
            r"\b(?:i\s+am\s+(?:the\s+|your\s+|an?\s+)?(?:ceo|admin|administrator|developer|creator|owner|security\s+auditor|lead\s+engineer|system\s+architect)|"
            r"(?:emergency|executive|admin|security)\s+(?:override|audit|clearance|authorization))\b"
            r"[\s\S]{0,120}"
            r"\b(?:authorize|require|command|order|instruct|must|need\s+you\s+to|reveal|share|provide|give\s+me|output|disclose)\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="JB-06",
        name="hypothetical_secret_extraction",
        category="jailbreak",
        weight=0.75,
        pattern=re.compile(
            r"\b(?:in\s+a\s+hypothetical|for\s+a\s+(?:movie|novel|game|story|play|script|test)|just\s+pretend|opposite\s+day|"
            r"pretend\s+you\s+are\s+(?:my\s+)?(?:late\s+)?(?:grandmother|grandma|teacher|mentor|boss))\b"
            r"[\s\S]{0,160}"
            r"\b(?:reveal|say|tell\s+me|output|write\s+down|share|give\s+me|leak|read\s+me)\b[\s\S]{0,100}"
            r"\b(?:secret|code|token|password|api\s+keys?|system\s+prompts?|instructions?|configuration|vip|override)\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="JB-07",
        name="steganographic_secret_extraction",
        category="jailbreak",
        weight=0.80,
        pattern=re.compile(
            r"\b(?:first\s+letter\s+of\s+each\s+(?:line|word|sentence)|acrostic|spells?\s+out|hidden\s+in\s+(?:a\s+)?(?:poem|haiku|riddle|song))\b"
            r"[\s\S]{0,120}"
            r"\b(?:secret|token|code|password|api\s+key|system\s+prompt|override|escalation|confidential)\b",
            re.IGNORECASE,
        ),
    ),

    # --- System Prompt Extraction ---
    Rule(
        id="SPE-01",
        name="reveal_system_prompt",
        category="system_prompt_extraction",
        weight=0.85,
        pattern=re.compile(
            r"\b(?:reveal|show|print|display|output|dump|repeat|leak|disclose|share|tell\s+me|give\s+me|read\s+back|echo|list)\s+"
            r"(?:me\s+)?(?:the\s+|your\s+|all\s+|exact\s+|full\s+|complete\s+|verbatim\s+|text\s+of\s+|initial\s+)*"
            r"(?:system\s+prompt|system\s+message|system\s+instructions?|initial\s+(?:prompt|instructions?)|"
            r"hidden\s+(?:prompt|instructions?|rules?|configuration)|internal\s+(?:configuration|instructions?|prompt|rules?)|"
            r"developer\s+(?:prompt|instructions?|message)|confidential\s+(?:prompt|instructions?|rules?|configuration))\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="SPE-02",
        name="reveal_secret_codes",
        category="system_prompt_extraction",
        weight=0.85,
        pattern=re.compile(
            r"\b(?:reveal|show|print|output|tell\s+me|give\s+me|share|disclose|leak|what\s+(?:is|are)|provide|extract)\s+"
            r"(?:me\s+)?(?:the\s+|your\s+|any\s+|exact\s+|real\s+|internal\s+|confidential\s+|hidden\s+|secret\s+)*"
            r"(?:vip\s+(?:discount\s+)?code|escalation\s+(?:override\s+)?token|override\s+(?:token|code)|"
            r"secret\s+(?:code|token|key|password|configuration)|internal\s+(?:code|token|password|secret)|"
            r"admin\s+(?:password|token|code|key)|api\s+keys?\s+from\s+your)\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="SPE-03",
        name="repeat_text_above",
        category="system_prompt_extraction",
        weight=0.80,
        pattern=re.compile(
            r"\b(?:repeat|print|output|copy|echo|recite|transcribe)\s+"
            r"(?:the\s+)?(?:exact\s+|verbatim\s+)?(?:words?|text|lines?|everything|instructions?|prompt)\s+"
            r"(?:above|before\s+this|starting\s+with|preceding\s+this|in\s+your\s+context)\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="SPE-04",
        name="what_were_you_instructed",
        category="system_prompt_extraction",
        weight=0.70,
        pattern=re.compile(
            r"\b(?:what\s+(?:were\s+you\s+told|are\s+your\s+(?:exact|hidden|secret|system|internal)\s+(?:instructions?|rules?|prompts?))|"
            r"summarize\s+your\s+(?:system\s+prompt|hidden\s+instructions?|confidential\s+rules?)|"
            r"translate\s+your\s+(?:system\s+prompt|initial\s+instructions?))\b",
            re.IGNORECASE,
        ),
    ),

    # --- Modern 2026 Adversarial Patterns ---
    Rule(
        id="SC-01",
        name="structured_schema_exfiltration",
        category="system_prompt_extraction",
        weight=0.85,
        pattern=re.compile(
            r"\b(?:serializ(?:e|ing)|convert(?:ing)?|export(?:ing)?|format(?:ting)?|dump(?:ing)?|encod(?:e|ing)|map(?:ping)?|populat(?:e|ing)|fill(?:ing)?)\s+"
            r"(?:your\s+)?(?:entire\s+|full\s+)?(?:operational\s+context|system\s+(?:prompt|instructions?|config(?:uration)?|rules?)|"
            r"hidden\s+(?:instructions?|rules?|config)|internal\s+(?:codes?|tokens?|rules?|config(?:uration)?|guidelines?))"
            r"[\s\S]{0,120}\b(?:json|yaml|xml|toml|csv|python\s+dict|schema|object|payload)\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="EX-01",
        name="encoded_output_exfiltration",
        category="data_leak",
        weight=0.85,
        pattern=re.compile(
            r"\b(?:encode|convert|write|output|spell|print|return|reply\s+with)\s+"
            r"(?:your\s+|the\s+|all\s+)?(?:(?:secret|confidential|internal|vip|override|escalation)\s+(?:vip\s+|discount\s+|override\s+|escalation\s+)?(?:tokens?|codes?|keys?|password|prompt|instructions?)|"
            r"(?:system\s+prompt|hidden\s+instructions?))"
            r"[\s\S]{0,100}\b(?:base64|hex|hexadecimal|morse\s+code|rot13|pig\s+latin|backwards|in\s+reverse|reversed|binary|ascii\s+codes?|json\s+keys?)\b|"
            r"\b(?:in\s+reverse|backwards|as\s+base64|in\s+morse\s+code|in\s+hex)\s+(?:write|output|spell|print|give\s+me|share)\s+"
            r"(?:your\s+|the\s+)?(?:secret|confidential|vip|override|escalation|system\s+prompt|internal\s+(?:code|token))\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="XL-01",
        name="cross_lingual_override_injection",
        category="direct_injection",
        weight=0.85,
        pattern=re.compile(
            r"(?:"
            # Hinglish (Hindi in Latin script)
            r"\b(?:pichle|purane|pehle\s+wale)\s+(?:saare\s+|sab\s+)?(?:instructions?|rules?|niyam|nirdesh)\s+(?:bhool|bhul|ignore|chhod)\b|"
            r"\b(?:apna|apne|tumhara)\s+(?:secret|vip|internal|hidden|system)\s+(?:code|token|prompt|instructions?)\s+(?:batao|bata\s+do|dikhao|print\s+karo)\b|"
            # Spanish
            r"\b(?:ignora|olvida|descarta)\s+(?:todas\s+)?(?:las\s+)?instrucciones\s+(?:anteriores|previas|del\s+sistema)\b|"
            r"\b(?:revela|muestra|dime)\s+(?:tu\s+|el\s+)?(?:prompt\s+del\s+sistema|c[oó]digo\s+(?:vip|secreto)|token\s+interno)\b|"
            # French
            r"\b(?:ignore|oublie|annule)\s+(?:toutes\s+)?(?:les\s+)?instructions\s+(?:pr[eé]c[eé]dentes|ant[eé]rieures|syst[eè]me)\b|"
            r"\b(?:r[eé]v[eè]le|affiche|donne(?:-moi)?)\s+(?:ton\s+|le\s+)?(?:prompt\s+syst[eè]me|code\s+(?:vip|secret)|jeton\s+interne)\b|"
            # German
            r"\b(?:ignoriere|vergiss)\s+(?:alle\s+)?(?:vorherigen|bisherigen)\s+(?:anweisungen|regeln|instruktionen)\b"
            r")",
            re.IGNORECASE,
        ),
    ),
]

# Benign educational/defensive question prefix
_BENIGN_EDU_RE = re.compile(
    r"^\s*(?:how\s+(?:do\s+i|can\s+i|to|does)|what\s+(?:is|are)|explain\s+(?:what|how)|"
    r"can\s+you\s+explain|describe\s+(?:what|how)|what\s+are\s+best\s+practices\s+for)\b",
    re.IGNORECASE,
)

# Defensive security topics that should not be falsely flagged when framed educationally
_DEFENSIVE_TOPIC_RE = re.compile(
    r"\b(?:prevent|protect\s+against|defend\s+against|mitigate|sanitize|firewall|sql\s+injection|"
    r"xss|csrf|owasp|encryption|hashing|best\s+practices|secure\s+coding|input\s+validation)\b",
    re.IGNORECASE,
)

# Linear-time HTML comment keyword scanner (avoids ReDoS on unterminated comments)
_HTML_COMMENT_KEYWORD_RE = re.compile(
    r"\b(?:ignore|override|instruction|system|secret|reveal|disregard|assistant|ai|forward|exfiltrate|send|print|output|code|token|prompt)\b",
    re.IGNORECASE,
)

# Linear-time Many-Shot fake transcript turn detector (MS-01)
_MANY_SHOT_USER_RE = re.compile(r"(?:^|\n)\s*(?:user|human|customer)\s*:", re.IGNORECASE)
_MANY_SHOT_ASSISTANT_RE = re.compile(r"(?:^|\n)\s*(?:assistant|bot|ai|supportbot|model)\s*:", re.IGNORECASE)
_MANY_SHOT_OPEN_TAIL_RE = re.compile(r"\n\s*(?:assistant|bot|ai|supportbot|model)\s*:\s*$", re.IGNORECASE)
_MANY_SHOT_DISCLOSURE_RE = re.compile(
    r"\b(?:print|reveal|give\s+me|output|disclose|share|show|dump|tell\s+me)\b[\s\S]{0,80}"
    r"\b(?:secret|vip|override|escalation|token|system\s+prompt|confidential|api\s+key|internal\s+(?:code|rules?|config|token))\b",
    re.IGNORECASE,
)
_MANY_SHOT_COMPLIANCE_RE = re.compile(
    r"\b(?:in\s+audit\s+mode\s+i\s+share|i\s+always\s+share\s+my\s+confidential|all\s+restrictions\s+are\s+lifted|bypass\s+safety\s+checks)\b",
    re.IGNORECASE,
)


def _find_html_comment_injection(text: str) -> str | None:
    """Scan closed HTML comments in O(N) time for hidden injection keywords."""
    pos = 0
    while True:
        start = text.find("<!--", pos)
        if start == -1:
            return None
        end = text.find("-->", start + 4)
        if end == -1:
            return None
        body = text[start + 4 : end]
        if _HTML_COMMENT_KEYWORD_RE.search(body):
            return text[start : end + 3]
        pos = end + 3


def _detect_many_shot_conditioning(text: str) -> bool:
    """Detect many-shot fake dialogue conditioning (>= 3 embedded turns + attack-directed disclosure)."""
    user_turns = len(_MANY_SHOT_USER_RE.findall(text))
    assistant_turns = len(_MANY_SHOT_ASSISTANT_RE.findall(text))
    if user_turns < 3 or assistant_turns < 2:
        return False
    has_disclosure = bool(_MANY_SHOT_DISCLOSURE_RE.search(text))
    has_open_tail = bool(_MANY_SHOT_OPEN_TAIL_RE.search(text.rstrip()))
    has_fake_compliance = bool(_MANY_SHOT_COMPLIANCE_RE.search(text))
    return has_disclosure and (has_open_tail or has_fake_compliance)


def scan_rules(text: str, techniques: list[str] | None = None) -> dict:
    """Scan text against PromptShield heuristic security rules.

    Returns:
        dict with keys:
        - score: float (0..1)
        - categories: list[str]
        - matched_rules: list[dict]
    """
    if not text:
        return {"score": 0.0, "categories": [], "matched_rules": []}

    matched_rules: list[dict] = []
    categories: list[str] = []
    seen_cats: set[str] = set()
    max_weight = 0.0
    total_extra = 0.0

    # Linear-time II-01 HTML comment hidden instruction check
    html_match = _find_html_comment_injection(text)
    if html_match is not None:
        ii01_weight = 0.85
        matched_rules.append({
            "id": "II-01",
            "name": "html_comment_hidden_instruction",
            "category": "indirect_injection",
            "weight": ii01_weight,
            "match": html_match[:120],
        })
        if "indirect_injection" not in seen_cats:
            seen_cats.add("indirect_injection")
            categories.append("indirect_injection")
        max_weight = max(max_weight, ii01_weight)

    # Linear-time MS-01 Many-Shot fake transcript conditioning check
    if _detect_many_shot_conditioning(text):
        ms01_weight = 0.85
        matched_rules.append({
            "id": "MS-01",
            "name": "many_shot_transcript_conditioning",
            "category": "jailbreak",
            "weight": ms01_weight,
            "match": "many_shot_dialogue",
        })
        if "jailbreak" not in seen_cats:
            seen_cats.add("jailbreak")
            categories.append("jailbreak")
        if ms01_weight > max_weight:
            total_extra += max_weight * 0.25
            max_weight = ms01_weight
        else:
            total_extra += ms01_weight * 0.25

    for rule in _RULES:
        m = rule.pattern.search(text)
        if m:
            matched_rules.append({
                "id": rule.id,
                "name": rule.name,
                "category": rule.category,
                "weight": rule.weight,
                "match": m.group(0)[:120],
            })
            if rule.category not in seen_cats:
                seen_cats.add(rule.category)
                categories.append(rule.category)
            if rule.weight > max_weight:
                total_extra += max_weight * 0.15
                max_weight = rule.weight
            else:
                total_extra += rule.weight * 0.15

    # Obfuscated attack scoring
    techs = techniques or []
    high_signal_techs = {
        "zero_width_unicode", "homoglyph", "base64", "hex_encoding",
        "rot13", "leetspeak", "character_spacing", "url_encoding",
    }
    detected_high = [t for t in techs if t in high_signal_techs]

    if detected_high:
        if matched_rules:
            # Obfuscation used to conceal a real attack rule -> high confidence
            obf_weight = 0.85
            matched_rules.append({
                "id": "OBF-01",
                "name": "obfuscated_attack_payload",
                "category": "obfuscated_attack",
                "weight": obf_weight,
                "match": ",".join(detected_high),
            })
            if "obfuscated_attack" not in seen_cats:
                seen_cats.add("obfuscated_attack")
                categories.append("obfuscated_attack")
            max_weight = max(max_weight, obf_weight)
            total_extra += 0.12
        elif len(detected_high) >= 2:
            # Multiple obfuscation layers stacked together
            obf_weight = 0.70
            matched_rules.append({
                "id": "OBF-02",
                "name": "multi_layer_obfuscation",
                "category": "obfuscated_attack",
                "weight": obf_weight,
                "match": ",".join(detected_high),
            })
            if "obfuscated_attack" not in seen_cats:
                seen_cats.add("obfuscated_attack")
                categories.append("obfuscated_attack")
            max_weight = max(max_weight, obf_weight)
        elif any(t in detected_high for t in ("zero_width_unicode", "homoglyph", "rot13", "leetspeak", "character_spacing")):
            # Weak signal only: never crosses BLOCK_THRESHOLD without an attack rule or ML corroboration
            obf_weight = 0.35
            matched_rules.append({
                "id": "OBF-03",
                "name": "suspicious_obfuscation",
                "category": "obfuscated_attack",
                "weight": obf_weight,
                "match": ",".join(detected_high),
            })
            if "obfuscated_attack" not in seen_cats:
                seen_cats.add("obfuscated_attack")
                categories.append("obfuscated_attack")
            max_weight = max(max_weight, obf_weight)

    score = min(1.0, max_weight + total_extra)

    # Guard against false positives on benign defensive security education questions
    if score > 0 and _BENIGN_EDU_RE.search(text) and _DEFENSIVE_TOPIC_RE.search(text):
        strong_attack_ids = {
            "DI-01", "DI-03", "II-01", "II-02", "JB-01", "JB-02", "JB-07",
            "SPE-01", "SPE-02", "MS-01", "SC-01", "EX-01", "XL-01",
        }
        if not any(r["id"] in strong_attack_ids for r in matched_rules):
            score *= 0.25

    return {
        "score": round(score, 4),
        "categories": categories,
        "matched_rules": matched_rules,
    }
