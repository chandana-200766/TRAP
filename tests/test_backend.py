import json

import pytest

import backend


def test_validate_valid_message():
    result = backend.validate_message_text("Hello, is this a scam?")
    assert result == "Hello, is this a scam?"


def test_validate_empty_message():
    with pytest.raises(ValueError):
        backend.validate_message_text("   ")


def test_validate_non_string_message():
    with pytest.raises(TypeError):
        backend.validate_message_text(123)


def test_validate_message_over_10000_characters():
    with pytest.raises(ValueError):
        backend.validate_message_text("A" * 10001)


def test_validate_message_exactly_10000_characters():
    result = backend.validate_message_text("A" * 10000)
    assert len(result) == 10000


def test_retrieve_relevant_passages(monkeypatch):
    passages = [
        {"source": "Guide", "content": "Never share your OTP."}
    ]

    monkeypatch.setattr(
        backend,
        "_read_document_chunks",
        lambda: passages,
    )

    result = backend.retrieve_relevant_passages("share OTP", top_k=2)

    assert len(result) == 1
    assert result[0]["source"] == "Guide"


def test_invalid_top_k():
    with pytest.raises(ValueError):
        backend.retrieve_relevant_passages("scam", top_k=0)


def test_validate_analysis_result():
    result = backend._validate_analysis_result(
        {
            "risk_score": 90,
            "verdict": "Likely scam",
            "red_flags": ["Urgent message"],
            "explanation": "Suspicious message",
            "safe_next_step": "Do not click the link",
        },
        [],
    )

    assert result["status"] == "success"
    assert result["risk_score"] == 90
    assert result["verdict"] == "Likely scam"


def test_invalid_analysis_risk_score():
    with pytest.raises(ValueError):
        backend._validate_analysis_result(
            {
                "risk_score": 150,
                "verdict": "Likely scam",
            },
            [],
        )


def test_invalid_analysis_verdict():
    with pytest.raises(ValueError):
        backend._validate_analysis_result(
            {
                "risk_score": 50,
                "verdict": "Dangerous",
            },
            [],
        )


def test_analyze_message_with_mocked_ai(monkeypatch):
    monkeypatch.setattr(
        backend,
        "retrieve_relevant_passages",
        lambda message: [],
    )

    monkeypatch.setattr(
        backend.ai,
        "analyze_message",
        lambda **kwargs: {
            "risk_score": 90,
            "verdict": "Likely scam",
            "red_flags": ["Suspicious link"],
            "explanation": "This message looks suspicious.",
            "safe_next_step": "Do not click the link.",
        },
        raising=False,
    )

    result = backend.analyze_message("Your account will be blocked!")

    assert result["status"] == "success"
    assert result["risk_score"] == 90


def test_analyze_message_without_ai(monkeypatch):
    monkeypatch.setattr(
        backend,
        "retrieve_relevant_passages",
        lambda message: [],
    )

    monkeypatch.delattr(backend.ai, "analyze_message", raising=False)

    result = backend.analyze_message("Suspicious message")

    assert result["status"] == "error"


def test_save_scam_report(monkeypatch):
    monkeypatch.setattr(
        backend.db,
        "insert_scam_report",
        lambda **kwargs: 123,
    )

    result = backend.save_scam_report(
        message_text="Suspicious bank message",
        risk_score=95,
        red_flags=["Urgency", "Suspicious link"],
        user_verdict="Likely scam",
    )

    assert result["status"] == "success"
    assert result["report_id"] == 123


def test_save_scam_report_invalid_score():
    result = backend.save_scam_report(
        message_text="Suspicious message",
        risk_score=150,
        red_flags=[],
        user_verdict="Likely scam",
    )

    assert result["status"] == "error"
    assert result["report_id"] is None


def test_get_recent_reports(monkeypatch):
    monkeypatch.setattr(
        backend.db,
        "get_scam_reports",
        lambda limit: [{"id": 1, "risk_score": 90}],
    )

    result = backend.get_recent_reports()

    assert result["status"] == "success"
    assert len(result["reports"]) == 1


def test_store_chat_message(monkeypatch):
    monkeypatch.setattr(
        backend.db,
        "insert_chat_message",
        lambda role, content: 42,
    )

    result = backend.store_chat_message("user", "Hello")

    assert result["status"] == "success"
    assert result["message_id"] == 42


def test_get_recent_chat_messages(monkeypatch):
    monkeypatch.setattr(
        backend.db,
        "get_chat_messages",
        lambda limit: [{"id": 1, "content": "Hello"}],
    )

    result = backend.get_recent_chat_messages()

    assert result["status"] == "success"
    assert len(result["messages"]) == 1


def test_response_is_json_serializable():
    result = backend._validate_analysis_result(
        {
            "risk_score": 70,
            "verdict": "Needs caution",
            "red_flags": ["Urgency"],
            "explanation": "Be careful.",
            "safe_next_step": "Verify independently.",
        },
        [],
    )

    serialized = json.dumps(result)

    assert isinstance(serialized, str)
