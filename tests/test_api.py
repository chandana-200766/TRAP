from fastapi.testclient import TestClient

import api


client = TestClient(api.app)


def test_health_endpoint_returns_ok():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_root_endpoint_returns_running_status():
    response = client.get("/")

    assert response.status_code == 200
    assert response.json() == {"status": "TRAP API running"}


def test_analyze_endpoint_returns_risk_score_verdict_and_reasons():
    response = client.post("/analyze", json={"text": "Send OTP urgently"})

    assert response.status_code == 200
    result = response.json()
    assert isinstance(result["risk_score"], int)
    assert isinstance(result["verdict"], str)
    assert isinstance(result["reasons"], list)
    assert result["risk_score"] > 0
    assert result["reasons"]


def test_ask_endpoint_returns_answer(monkeypatch):
    monkeypatch.setattr(api.backend.db, "insert_chat_message", lambda role, content: 1)

    response = client.post("/ask", json={"question": "How to check job offer?"})

    assert response.status_code == 200
    assert isinstance(response.json().get("answer"), str)
    assert response.json()["answer"].strip()


def test_analyze_rejects_invalid_request_text():
    response = client.post("/analyze", json={"text": ""})

    assert response.status_code == 422


def test_analyze_maps_backend_failure_to_service_unavailable(monkeypatch):
    monkeypatch.setattr(
        api.backend,
        "analyze_message",
        lambda text: {"status": "error", "message": "Analysis service failed"},
    )

    response = client.post("/analyze", json={"text": "Suspicious message"})

    assert response.status_code == 503
    assert response.json()["detail"] == "Analysis service failed"


def test_ask_maps_backend_failure_to_service_unavailable(monkeypatch):
    monkeypatch.setattr(
        api.backend,
        "answer_safety_question",
        lambda question: {"status": "error", "message": "Answer service failed"},
    )

    response = client.post("/ask", json={"question": "How do I verify a job offer?"})

    assert response.status_code == 503
    assert response.json()["detail"] == "Answer service failed"
