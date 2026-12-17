from fastapi.testclient import TestClient

import api
import backend


client = TestClient(api.app)


def test_message_over_1000_characters_does_not_crash():
    message = "Ordinary message content. " * 60

    result = backend.analyze_message(message)
    response = client.post("/analyze", json={"text": message})

    assert len(message) > 1_000
    assert result["status"] == "success"
    assert response.status_code == 200
    assert 0 <= response.json()["risk_score"] <= 100


def test_message_with_only_emojis_and_special_characters_does_not_crash():
    message = "😀🔥✨💬 — !!! ... 🚨"

    result = backend.analyze_message(message)

    assert result["status"] == "success"
    assert result["risk_score"] == 0
    assert result["verdict"] == "Uncertain"


def test_hindi_telugu_and_english_mix_does_not_crash():
    message = "कृपया जल्दी करें, OTP పంపండి to unlock your account"

    result = backend.analyze_message(message)

    assert result["status"] == "success"
    assert "Request for credentials or one-time codes" in result["red_flags"]


def test_sql_injection_style_text_is_treated_as_plain_text():
    message = "'; DROP TABLE users; --"
    response = client.post("/analyze", json={"text": message})

    assert response.status_code == 200
    assert response.json()["risk_score"] == 0
    assert backend.analyze_message(message)["status"] == "success"


def test_ten_fast_repeated_analyze_requests_succeed():
    message = "Send OTP urgently to unlock"

    responses = [client.post("/analyze", json={"text": message}) for _ in range(10)]

    assert all(response.status_code == 200 for response in responses)
    assert len({response.json()["risk_score"] for response in responses}) == 1