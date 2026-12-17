# PROJECT TRAP – Detect the Scam Before It Traps You

An AI-assisted scam-awareness application for checking suspicious messages, emails, job offers, and URLs. Results are awareness guidance, not legal or professional certainty.

> Scam-message checks and document-grounded answers currently use local deterministic rules. No Gemini API calls or AI tool calling are used.

## One Project, Two Ways to Use

PROJECT TRAP has two entry points for different audiences. Both call the same `backend.py` analysis and question-answering functions; scam detection is implemented once in `ai.py`.

1. **Website for users (port 8501):** run `streamlit run app.py`, then open http://localhost:8501.
2. **API for other apps (port 8000):** run `uvicorn api:app --reload --port 8000`, then open http://127.0.0.1:8000/docs.

**Why two URLs?** The website is for people; the API lets other applications integrate with the same scam-awareness features.

## Project structure

- `app.py` — Streamlit interface
- `backend.py` — shared application logic
- `ai.py` — local scam-indicator rules and passage-based answers
- `db.py` — SQLite operations
- `api.py` — FastAPI REST API
- `data/` — local scam-awareness reference documents
- `docs/` — project specifications and build notes
- `tests/` — automated tests
 
