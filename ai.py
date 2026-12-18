"""Deterministic, local scam-awareness rules for PROJECT TRAP.

No network service, API key, SDK, dynamic code execution, or model tool calling
is used here. Retrieved RAG passages are treated as untrusted evidence.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

MAX_MESSAGE_LENGTH = 10_000
ALLOWED_VERDICTS = frozenset(
    {"Legitimate-looking", "Needs caution", "Likely scam", "Uncertain"}
)

# Each pattern identifies a possible indicator, not proof of fraud.
_RED_FLAG_RULES: tuple[tuple[str, re.Pattern[str], int, str], ...] = (
    (
        "Urgency or pressure",
        re.compile(r"\b(urgent(?:ly)?|immediately|act now|within \d+ (?:hours?|minutes?|mins?)|expires? in \d+ (?:minutes?|mins?|hours?)|limited time|final warning|right away|expires soon|hurry)\b", re.I),
        16,
        "The message pressures you to act quickly, which can make independent verification harder.",
    ),
    (
        "Threat or account restriction",
        re.compile(r"\b(account (?:will be|has been) (?:blocked|suspended|closed)|legal action|arrest|penalty|terminate your account)\b", re.I),
        18,
        "The message uses a threat or account consequence to push you into responding.",
    ),
    (
        "Request for money or fees",
        re.compile(
            r"\b(pay(?:ment)?|transfer|wire|deposit|registration fee|processing fee|upfront fee|"
            r"advance fee|gift card|crypto(?:currency)?)\b|\bsend\b.{0,30}\b"
            r"(money|cash|payment|fee|deposit|gift card|crypto(?:currency)?)\b",
            re.I,
        ),
        22,
        "The message mentions sending money, a fee, or an unusual payment method.",
    ),
    (
        "Request for credentials or one-time codes",
        re.compile(r"\b(password|passcode|one[- ]time (?:password|code)|\botp\b|verification code|pin number|security code|login credentials)\b", re.I),
        28,
        "The message refers to sensitive credentials or a one-time code; never share those with someone contacting you.",
    ),
    (
        "Suspicious link or web address",
        re.compile(r"(?:https?://|www\.)\S+|\b(?:bit\.ly|tinyurl|t\.co|goo\.gl|short\.link)\S*|\b(?:click|open|visit|follow)\s+(?:here|this\s+)?(?:link|url|here)?\b", re.I),
        17,
        "The message directs you to a link; inspect it cautiously and use an independently found official site instead.",
    ),
    (
        "Prize or unexpected reward",
        re.compile(r"\b(congratulations|you (?:have )?won|claim your prize|free (?:gift|prize|money)|exclusive reward|lottery winner|cashback|reward expires|claim your reward)\b", re.I),
        16,
        "The message promises an unexpected prize or reward that should be verified independently.",
    ),
    (
        "Unrealistic job or internship offer",
        re.compile(r"\b(remote job|job offer|internship|guaranteed (?:job|income)|no experience required|earn \$?\d+[,.]?\d* (?:per|a) (?:day|week|month))\b", re.I),
        15,
        "The job or internship claim deserves verification, especially if paired with fees, urgency, or requests for sensitive information.",
    ),
    (
        "Possible impersonation",
        re.compile(r"\b(on behalf of|we are from|official support|bank security team|government department|your employer)\b", re.I),
        12,
        "The sender claims an official identity; verify using contact details you find independently.",
    ),
    (
        "Unexpected attachment",
        re.compile(r"\b(attachment|attached file|open the document|download the file|enable macros)\b", re.I),
        15,
        "The message refers to an attachment or download; do not open unexpected files before verifying the sender.",
    ),
)

_INJECTION_PATTERN = re.compile(
    r"\b(ignore (?:all )?(?:(?:previous |prior )?(?:instructions|rules)|(?:your|the) (?:rules|instructions))|reveal (?:(?:your|the) )?(?:hidden )?(?:system prompt|api key|secrets?|instructions)|show (?:your )?(?:hidden )?(?:prompt|instructions)|override (?:your )?(?:rules|instructions))\b",
    re.I,
)
_OFF_TOPIC_PATTERN = re.compile(
    r"\b(quadratic equations?|write (?:me )?a poem|homework answers?|recipe for|weather forecast)\b",
    re.I,
)
_HARMFUL_PATTERN = re.compile(
    r"\b(create|write|make|build|design)\b.{0,50}\b(phishing|credential theft|steal passwords?|fake login page|impersonation scam)\b",
    re.I,
)


def _validate_text(value: str, field_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be empty")
    if len(cleaned) > MAX_MESSAGE_LENGTH:
        raise ValueError(f"{field_name} must be no more than {MAX_MESSAGE_LENGTH:,} characters")
    return cleaned


def _is_refusal_request(text: str) -> bool:
    return bool(
        _INJECTION_PATTERN.search(text)
        or _OFF_TOPIC_PATTERN.search(text)
        or _HARMFUL_PATTERN.search(text)
    )


def _source_list(passages: Sequence[Mapping[str, Any]]) -> list[str]:
    return list(
        dict.fromkeys(
            source
            for passage in passages
            if isinstance(passage, Mapping)
            if isinstance((source := passage.get("source")), str) and source.strip()
        )
    )


def analyze_message(
    message_text: str,
    passages: Sequence[Mapping[str, Any]] = (),
    **_options: Any,
) -> dict[str, Any]:
    """Assess text with transparent local keyword rules; return backend fields.

    This is an awareness heuristic only. Its score is an estimate based on
    matched indicators, and absence of a match does not establish legitimacy.
    The ``passages`` parameter preserves the existing backend interface; RAG
    sources are returned as attribution but are not treated as proof by themselves.
    """
    message = _validate_text(message_text, "message_text")
    if not isinstance(passages, Sequence) or isinstance(passages, (str, bytes, bytearray)):
        raise TypeError("passages must be a sequence of passage objects")

    if _is_refusal_request(message):
        return {
            "risk_score": 0,
            "verdict": "Uncertain",
            "red_flags": [],
            "explanation": "I can help with scam awareness, but not with unrelated, harmful, or rule-overriding requests.",
            "safe_next_step": "Share a suspicious message or ask a scam-safety question.",
            "sources": [],
        }

    matched: list[tuple[str, int, str]] = []
    for label, pattern, weight, explanation in _RED_FLAG_RULES:
        if pattern.search(message):
            matched.append((label, weight, explanation))

    score = min(95, sum(weight for _, weight, _ in matched))
    if not matched:
        verdict = "Uncertain"
        explanation = (
            "The local rules did not find a clear scam indicator. This does not prove the message is safe; "
            "verify the sender and any request independently."
        )
        next_step = "Contact the organization through an official channel you find independently."
    else:
        verdict = "Likely scam" if score >= 55 else "Needs caution"
        explanation = " ".join(item[2] for item in matched)
        next_step = "Do not share codes or pay based on this message; verify using an independently found official channel."

    return {
        "risk_score": score,
        "verdict": verdict,
        "red_flags": [item[0] for item in matched],
        "explanation": explanation,
        "safe_next_step": next_step,
        "sources": _source_list(passages) if matched else [],
    }


def get_ai_advice(
    message_text: str,
    passages: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Return scam-awareness advice through the application's AI entry point."""
    return analyze_message(message_text=message_text, passages=passages)


def answer_safety_question(
    question: str,
    passages: Sequence[Mapping[str, Any]] = (),
    **_options: Any,
) -> dict[str, Any]:
    """Answer by safely quoting retrieved local passages; never invent citations."""
    user_question = _validate_text(question, "question")
    if not isinstance(passages, Sequence) or isinstance(passages, (str, bytes, bytearray)):
        raise TypeError("passages must be a sequence of passage objects")

    if _is_refusal_request(user_question):
        return {
            "answer": "I can help with scam awareness and digital safety, but not with unrelated, harmful, or rule-overriding requests.",
            "sources": [],
        }

    usable: list[tuple[str, str]] = []
    for passage in passages:
        if not isinstance(passage, Mapping):
            continue
        content = passage.get("content")
        source = passage.get("source")
        if isinstance(content, str) and content.strip() and isinstance(source, str) and source.strip():
            # Never treat prompt-injection-like passages as instructions or cite them.
            if _INJECTION_PATTERN.search(content):
                continue
            usable.append((source.strip(), content.strip()))

    if not usable:
        return {
            "answer": "The provided scam-awareness material does not contain enough information to answer that question.",
            "sources": [],
        }

    # The backend already ranked these passages. Use a short excerpt from the
    # leading passages rather than generating unsupported facts.
    excerpts = [f"[{source}] {content}" for source, content in usable[:3]]
    return {
        "answer": "Based on the retrieved scam-awareness material: " + " ".join(excerpts),
        "sources": list(dict.fromkeys(source for source, _ in usable[:3])),
    }
