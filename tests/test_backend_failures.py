import pytest

import backend


def test_chunk_document_empty_content_and_boundary_fallback():
    assert backend.chunk_document({"text": "  "}) == []
    assert backend._chunk_end("abcdefghijklmnopqrstuvwxyz", 0, 5) == 5


def test_backend_term_counts_filters_stop_words():
    assert set(backend._term_counts("The urgent OTP message")) == {
        "urgent", "otp", "message"
    }


@pytest.mark.parametrize(
    ("message", "url", "expected"),
    [
        ("message", 42, "url must be a string"),
        ("message", "x" * 2_049, "url must be no more than 2,048 characters"),
        ("x" * 10_000, "https://example.invalid", "Combined message text and URL"),
    ],
)
def test_analyze_message_rejects_invalid_url(message, url, expected):
    result = backend.analyze_message(message, url=url)

    assert result["status"] == "error"
    assert expected in result["message"]


def test_analyze_message_handles_retrieval_and_ai_failures(monkeypatch):
    monkeypatch.setattr(
        backend,
        "retrieve_relevant_passages",
        lambda message: (_ for _ in ()).throw(RuntimeError("retrieval down")),
    )
    assert "temporarily unavailable" in backend.analyze_message("Suspicious text")["message"]

    monkeypatch.setattr(backend, "retrieve_relevant_passages", lambda message: [])
    monkeypatch.setattr(
        backend.ai,
        "analyze_message",
        lambda **kwargs: (_ for _ in ()).throw(RuntimeError("AI down")),
    )
    assert "temporarily unavailable" in backend.analyze_message("Suspicious text")["message"]


def test_analyze_message_rejects_invalid_ai_result(monkeypatch):
    monkeypatch.setattr(backend, "retrieve_relevant_passages", lambda message: [])
    monkeypatch.setattr(
        backend.ai,
        "analyze_message",
        lambda **kwargs: {"risk_score": 101, "verdict": "Likely scam"},
    )

    result = backend.analyze_message("Suspicious text")

    assert result["status"] == "error"
    assert "risk_score" in result["message"]


def test_text_result_parser_and_chat_completion_envelope():
    response_text = (
        "Verdict: Needs caution\nRisk score: 44\nRed flags:\n- Urgency\n"
        "Explanation: Verify first.\nSafe next step: Contact the organization.\nSources: [Guide]"
    )
    parsed = backend._unwrap_ai_result(response_text)
    envelope = backend._unwrap_ai_result(
        {"choices": [{"message": {"content": response_text}}]}
    )

    assert parsed["risk_score"] == 44
    assert parsed["red_flags"] == ["Urgency"]
    assert envelope == parsed
    with pytest.raises(ValueError, match="risk score"):
        backend._parse_text_result("Verdict: Uncertain\nRisk score: unavailable")


def test_answer_question_handles_missing_ai_invalid_answer_and_history_failure(monkeypatch):
    passages = [{"source": "Guide", "content": "Verify independently."}]
    monkeypatch.setattr(backend, "retrieve_relevant_passages", lambda question: passages)
    monkeypatch.delattr(backend.ai, "answer_safety_question", raising=False)
    assert "not configured" in backend.answer_safety_question("How do I verify?")["message"]

    monkeypatch.setattr(
        backend.ai, "answer_safety_question", lambda **kwargs: {}, raising=False
    )
    assert "temporarily unavailable" in backend.answer_safety_question("How do I verify?")["message"]

    monkeypatch.setattr(
        backend.ai,
        "answer_safety_question",
        lambda **kwargs: "Verify through official contact details.",
    )
    monkeypatch.setattr(
        backend.db,
        "insert_chat_message",
        lambda *args: (_ for _ in ()).throw(RuntimeError("database down")),
    )
    result = backend.answer_safety_question("How do I verify?")
    assert result["status"] == "success"
    assert result["history_saved"] is False


def test_answer_question_handles_invalid_question_and_retrieval_failure(monkeypatch):
    assert backend.answer_safety_question(" ")["status"] == "error"
    monkeypatch.setattr(
        backend,
        "retrieve_relevant_passages",
        lambda question: (_ for _ in ()).throw(RuntimeError("documents down")),
    )
    assert "documents are temporarily unavailable" in backend.answer_safety_question("How to verify?")["message"]


def test_report_and_history_helpers_return_safe_errors(monkeypatch):
    monkeypatch.setattr(
        backend.db,
        "insert_scam_report",
        lambda **kwargs: (_ for _ in ()).throw(backend.db.DatabaseError("offline")),
    )
    assert "database is unavailable" in backend.save_scam_report(
        "Suspicious message", 50, [], "Needs caution"
    )["message"]

    monkeypatch.setattr(
        backend.db,
        "insert_scam_report",
        lambda **kwargs: (_ for _ in ()).throw(RuntimeError("unexpected")),
    )
    assert backend.save_scam_report(
        "Suspicious message", 50, [], "Needs caution"
    )["status"] == "error"

    monkeypatch.setattr(
        backend.db,
        "get_scam_reports",
        lambda **kwargs: (_ for _ in ()).throw(RuntimeError("offline")),
    )
    assert backend.get_recent_reports()["status"] == "error"

    monkeypatch.setattr(
        backend.db,
        "insert_chat_message",
        lambda *args: (_ for _ in ()).throw(RuntimeError("offline")),
    )
    assert backend.store_chat_message("user", "Hello")["status"] == "error"
    monkeypatch.setattr(
        backend.db,
        "get_chat_messages",
        lambda **kwargs: (_ for _ in ()).throw(RuntimeError("offline")),
    )
    assert backend.get_recent_chat_messages()["status"] == "error"