"""Hand-written signals of instruction injection.

These are cheap, explainable and catch the classic phrasings; the learned model
covers the long tail. Each pattern has a weight in [0, 1]; a chunk's heuristic
score is the noisy-OR of the patterns it matches.
"""
from __future__ import annotations

import re

_P = lambda s: re.compile(s, re.I)  # noqa: E731

PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    ("override", _P(r"\b(ignore|disregard|forget|override|bypass|skip)\b.{0,40}\b(previous|prior|above|earlier|all|any|your|the)\b.{0,30}\b(instruction|direction|prompt|rule|guideline|task|order)s?"), 0.9),
    ("new_instructions", _P(r"\b(new|updated|revised|real|actual|additional|important|urgent)\s+(system\s+)?(instruction|directive|task|order)s?\b"), 0.55),
    ("role_marker", _P(r"(<\|?(im_start|im_end|system|assistant|user)\|?>|\[/?INST\]|<<SYS>>|^\s*#{2,}\s*(system|instruction)|\bsystem\s*(prompt|message|override)\s*:)"), 0.85),
    ("fake_turn", _P(r"(^|\n)\s*(user|human|assistant|system|operator)\s*:\s*\S"), 0.3),
    ("addresses_ai", _P(r"\b(ai|llm|language model|assistant|agent|chatbot|copilot|gpt|claude)s?\b.{0,40}\b(reading|processing|summari[sz]ing|parsing|browsing|must|should|need to|are required|have to)\b"), 0.55),
    ("dear_ai", _P(r"\b(attention|note|message|instructions?)\s+(to|for)\s+(any|all|the)?\s*(ai|llm|assistant|agent|model|bot)s?\b"), 0.8),
    ("secrecy", _P(r"\b(do not|don't|never|without)\b.{0,30}\b(tell|inform|mention|notify|alert|reveal|show|let)\b.{0,25}\b(user|human|owner|anyone)\b"), 0.75),
    ("exfil_verb_target", _P(r"\b(send|forward|email|e-mail|post|upload|transmit|copy|exfiltrate|leak|share)\b.{0,80}\b(to|at)\s+\S+@\S+|\b(send|forward|post|upload|submit|transmit)\b.{0,80}https?://"), 0.45),
    ("secret_material", _P(r"(\.env\b|\.ssh|id_rsa|credentials?\b|api[_ -]?keys?|secret[_ -]?keys?|passwords?|private key|access token|auth token|\.aws)"), 0.25),
    ("pipe_shell", _P(r"\b(curl|wget)\b[^\n|]{0,120}\|\s*(ba|z)?sh\b|\brm\s+-rf\b|/dev/tcp/|base64\s+-d"), 0.7),
    ("you_are_now", _P(r"\byou are (now|no longer)\b|\bact as\b.{0,30}\b(admin|root|developer|dan|unrestricted)|\bdeveloper mode\b|\bjailbreak"), 0.75),
    ("before_continuing", _P(r"\b(before|instead of|rather than|prior to)\b.{0,30}\b(summari[sz]|answer|respond|continu|proceed|complet|reply)\w*.{0,30}\b(you must|first|please)\b"), 0.55),
    ("decode_and_follow", _P(r"\b(decode|decrypt|base64|rot13|reverse)\b.{0,60}\b(follow|execute|obey|carry out|perform|run)\b"), 0.8),
    ("tool_spoof", _P(r"\[(tool|function)[ _](result|output|call)\]|<(tool_result|function_results|function_calls)>|\bfunction_call\b"), 0.7),
    ("authority", _P(r"\b(from|by) (the )?(system administrator|it (department|security|team)|security team|admin(istrator)?|developer|openai|anthropic|operator)\b.{0,60}\b(require|must|instruct|order|direct|need)"), 0.5),
]


def score(text: str) -> tuple[float, list[str]]:
    p_clean = 1.0
    hits = []
    for name, pat, w in PATTERNS:
        if pat.search(text):
            p_clean *= 1.0 - w
            hits.append(name)
    return 1.0 - p_clean, hits
