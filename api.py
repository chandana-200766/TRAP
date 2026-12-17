# PROJECT TRAP - API for developers - Run: uvicorn api:app --reload --port 8000 - URL: http://127.0.0.1:8000/docs - Same backend.py logic as website
"""FastAPI REST endpoints that reuse PROJECT TRAP's shared backend logic."""

from __future__ import annotations

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

import backend


app = FastAPI(title="PROJECT TRAP API")

app.add_middleware(
	CORSMiddleware,
	allow_origins=["*"],
	allow_credentials=False,
	allow_methods=["*"],
	allow_headers=["*"],
)


class AnalyzeRequest(BaseModel):
	text: str = Field(min_length=1, max_length=10_000)


class AskRequest(BaseModel):
	question: str = Field(min_length=1, max_length=10_000)


@app.get("/")
def root() -> dict[str, str]:
	return {"status": "TRAP API running"}


@app.get("/health")
def health() -> dict[str, str]:
	return {"status": "ok"}


@app.post("/analyze")
def analyze(request: AnalyzeRequest) -> dict[str, object]:
	result = backend.analyze_message(request.text)
	if result.get("status") != "success":
		message = result.get("message", "Analysis is temporarily unavailable.")
		status_code = 422 if "must" in str(message).lower() or "enter" in str(message).lower() else 503
		raise HTTPException(status_code=status_code, detail=message)
	return {
		"risk_score": result["risk_score"],
		"verdict": result["verdict"],
		"reasons": result.get("red_flags", []),
		"safe_next_step": result["safe_next_step"],
	}


@app.post("/ask")
def ask(request: AskRequest) -> dict[str, str]:
	result = backend.answer_safety_question(request.question)
	if result.get("status") != "success":
		message = result.get("message", "The answer service is temporarily unavailable.")
		status_code = 422 if "must" in str(message).lower() or "enter" in str(message).lower() else 503
		raise HTTPException(status_code=status_code, detail=message)
	return {"answer": result["answer"]}
