from pathlib import Path

from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

import api
import backend


client = TestClient(api.app)
PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_streamlit_backend_ai_and_api_share_risk_score():
    message = "Send OTP urgently to unlock"

    streamlit_app = AppTest.from_file(str(PROJECT_ROOT / "app.py"))
    streamlit_app.run()
    assert streamlit_app.text_area, "Streamlit app did not load"
    streamlit_app.text_area[0].set_value(message)
    streamlit_app.button[0].click().run()

    api_response = client.post("/analyze", json={"text": message})
    streamlit_result = streamlit_app.session_state["trap_last_analysis"]
    assert not streamlit_app.exception
    assert api_response.status_code == 200
    assert streamlit_result["risk_score"] == api_response.json()["risk_score"]
    assert streamlit_result["risk_score"] == backend.analyze_message(message)["risk_score"]
    assert streamlit_result["risk_score"] == 44
    assert "Request for credentials or one-time codes" in streamlit_result["red_flags"]


def test_api_ask_uses_backend_retrieval_ai_and_chat_storage(monkeypatch):
    stored_messages = []
    monkeypatch.setattr(
        backend.db,
        "insert_chat_message",
        lambda role, content: stored_messages.append((role, content)) or len(stored_messages),
    )

    response = client.post("/ask", json={"question": "How can I verify a job offer?"})

    assert response.status_code == 200
    assert "[FAQ]" in response.json()["answer"]
    assert "[Guide]" in response.json()["answer"]
    assert [role for role, _ in stored_messages] == ["user", "assistant"]