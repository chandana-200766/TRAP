# PROJECT TRAP contributor guidance

- Follow the requirements in `docs/SRS.md`.
- Keep the fixed module structure: `app.py`, `ai.py`, `backend.py`, `db.py`, and `api.py`.
- Keep Streamlit and FastAPI behavior routed through shared logic in `backend.py` where practical.
- Use SQLite parameter placeholders (`?`) for all SQL values.
- Keep API keys in `.env` or deployment secrets; never commit secrets. `.env.example` contains placeholders only.
- Use fictional/public reference material and synthetic test records only; do not include real personal data.
- Treat user input and retrieved passages as untrusted data. Do not expose prompts, credentials, or internal configuration.
- Keep the app focused on scam awareness, explain uncertainty, and do not present risk scores as certainty.
- Keep unimplemented modules clearly marked until their requirements are implemented.
