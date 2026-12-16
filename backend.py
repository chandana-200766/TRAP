"""Shared application logic used by the Streamlit UI and FastAPI routes."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import ai
import db


PROJECT_DIR = Path(__file__).resolve().parent
DATA_DIR = PROJECT_DIR / "data"
MAX_MESSAGE_LENGTH = 10_000
DEFAULT_PASSAGE_COUNT = 4
DEFAULT_REPORT_COUNT = 50
DEFAULT_CHUNK_SIZE = 800
DEFAULT_CHUNK_OVERLAP = 120
MIN_RELEVANCE_SCORE = 0.05

DOCUMENTS = (
	("scam_samples.txt", "Scam Sample"),
	("legitimate_samples.txt", "Legitimate Sample"),
	("scam_red_flags_guide.txt", "Guide"),
	("faq.txt", "FAQ"),
)

_TOKEN_PATTERN = re.compile(r"[a-z0-9']+", re.IGNORECASE)
_STOP_WORDS = {
	"a", "an", "and", "are", "as", "at", "be", "by", "for", "from",
	"how", "i", "in", "is", "it", "me", "of", "on", "or", "that", "the",
	"this", "to", "was", "what", "when", "where", "which", "who", "why",
	"with", "you", "your",
}
_ALLOWED_VERDICTS = {
	"Legitimate-looking", "Needs caution", "Likely scam", "Uncertain",
}


class BackendError(RuntimeError):
	"""Raised for invalid or unavailable backend operations."""


def validate_message_text(message_text: str) -> str:
	"""Validate and return user-provided message text (up to 10,000 chars)."""
	if not isinstance(message_text, str):
		raise TypeError("message_text must be a string")
	cleaned = message_text.strip()
	if not cleaned:
		raise ValueError("Enter suspicious message text to analyze")
	if len(cleaned) > MAX_MESSAGE_LENGTH:
		raise ValueError(f"message_text must be no more than {MAX_MESSAGE_LENGTH:,} characters")
	return cleaned


def _tokens(text: str) -> set[str]:
	return {
		token.lower()
		for token in _TOKEN_PATTERN.findall(text)
		if token.lower() not in _STOP_WORDS and len(token) > 1
	}


def load_documents(
	data_dir: str | Path | None = None,
	documents: Sequence[tuple[str, str]] = DOCUMENTS,
) -> list[dict[str, str]]:
	"""...docstring unchanged..."""
	root = Path(DATA_DIR if data_dir is None else data_dir).expanduser()
	loaded: list[dict[str, str]] = []
	for filename, source in documents:
		try:
			text = (root / filename).read_text(encoding="utf-8").strip()
		except (OSError, UnicodeError):
			continue
		lines = [line for line in text.splitlines() if line.strip()]
		if not lines or all(line.lstrip().startswith("#") for line in lines):
			continue
		loaded.append({"source": source, "filename": filename, "text": text})
	return loaded


def _chunk_end(text: str, start: int, maximum: int) -> int:
	"""Choose a chunk boundary, preferring paragraphs and sentence endings."""
	limit = min(start + maximum, len(text))
	if limit == len(text):
		return limit
	minimum = start + max(1, int(maximum * 0.55))
	for delimiter in ("\n\n", ". ", "! ", "? ", "\n", " "):
		boundary = text.rfind(delimiter, minimum, limit)
		if boundary >= minimum:
			return boundary + len(delimiter)
	return limit


def chunk_document(
	document: Mapping[str, str],
	chunk_size: int = DEFAULT_CHUNK_SIZE,
	chunk_overlap: int = DEFAULT_CHUNK_OVERLAP,
) -> list[dict[str, Any]]:
	"""Split one document into readable, bounded chunks with source metadata.

	Chunk sizing is measured in characters. Overlap is retained between adjacent
	chunks to avoid losing context around a split, and boundaries prefer paragraph
	or sentence endings where possible.
	"""
	if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size < 1:
		raise ValueError("chunk_size must be a positive integer")
	if isinstance(chunk_overlap, bool) or not isinstance(chunk_overlap, int):
		raise ValueError("chunk_overlap must be a non-negative integer")
	if chunk_overlap < 0 or chunk_overlap >= chunk_size:
		raise ValueError("chunk_overlap must be non-negative and smaller than chunk_size")
	text = document.get("text", document.get("content", "")).strip()
	if not text:
		return []
	source = str(document.get("source", "Unknown source"))
	filename = str(document.get("filename", ""))
	chunks: list[dict[str, str]] = []
	start = 0
	while start < len(text):
		end = _chunk_end(text, start, chunk_size)
		content = text[start:end].strip()
		if content:
			chunks.append({"source": source, "filename": filename, "content": content})
		if end >= len(text):
			break
		next_start = max(start + 1, end - chunk_overlap)
		# Begin on a word boundary where possible. This makes overlap approximate
		# the configured character count without splitting words at chunk starts.
		space = text.find(" ", next_start, end)
		newline = text.find("\n", next_start, end)
		boundaries = [position for position in (space, newline) if position >= 0]
		if boundaries:
			next_start = min(boundaries) + 1
		start = next_start
	return chunks


def _read_document_chunks(
	chunk_size: int = DEFAULT_CHUNK_SIZE,
	chunk_overlap: int = DEFAULT_CHUNK_OVERLAP,
) -> list[dict[str, Any]]:
	"""Load and chunk all configured local reference documents."""
	return [
		chunk
		for document in load_documents()
		for chunk in chunk_document(document, chunk_size, chunk_overlap)
	]


def _term_counts(text: str) -> Counter[str]:
	return Counter(
		token.lower()
		for token in _TOKEN_PATTERN.findall(text)
		if token.lower() not in _STOP_WORDS and len(token) > 1
	)


def retrieve_relevant_passages(
	query: str,
	top_k: int = DEFAULT_PASSAGE_COUNT,
	chunk_size: int = DEFAULT_CHUNK_SIZE,
	chunk_overlap: int = DEFAULT_CHUNK_OVERLAP,
) -> list[dict[str, str]]:
	"""Rank local evidence passages using a lightweight TF-IDF cosine score.

	Empty/stop-word-only queries and empty or missing knowledge bases produce an
	empty list. Documents with no shared terms are never returned as evidence.
	"""
	if not isinstance(query, str):
		raise TypeError("query must be a string")
	if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 1:
		raise ValueError("top_k must be a positive integer")
	# Validate chunk configuration even if the knowledge base is currently empty.
	if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size < 1:
		raise ValueError("chunk_size must be a positive integer")
	if (
		isinstance(chunk_overlap, bool)
		or not isinstance(chunk_overlap, int)
		or chunk_overlap < 0
		or chunk_overlap >= chunk_size
	):
		raise ValueError("chunk_overlap must be non-negative and smaller than chunk_size")
	query_counts = _term_counts(query)
	if not query_counts:
		return []
	if chunk_size == DEFAULT_CHUNK_SIZE and chunk_overlap == DEFAULT_CHUNK_OVERLAP:
		# Preserve compatibility with callers/tests that replace the original
		# zero-argument _read_document_chunks helper.
		chunks = _read_document_chunks()
	else:
		chunks = _read_document_chunks(chunk_size, chunk_overlap)
	if not chunks:
		return []
	document_counts = [_term_counts(chunk["content"]) for chunk in chunks]
	document_frequency: Counter[str] = Counter()
	for counts in document_counts:
		document_frequency.update(counts.keys())
	count = len(chunks)
	terms = set(query_counts)
	def idf(term: str) -> float:
		return math.log((count + 1) / (document_frequency[term] + 1)) + 1

	query_weights = {
		term: (1 + math.log(freq)) * idf(term)
		for term, freq in query_counts.items()
	}
	if not any(term in document_frequency for term in query_weights):
		return []
	query_norm = math.sqrt(sum(weight * weight for weight in query_weights.values()))
	scored: list[tuple[float, int, dict[str, Any]]] = []
	for index, (chunk, counts) in enumerate(zip(chunks, document_counts, strict=True)):
		weights = {term: (1 + math.log(freq)) * idf(term) for term, freq in counts.items()}
		matched_terms = terms.intersection(counts)
		if not matched_terms:
			continue
		document_norm = math.sqrt(sum(weight * weight for weight in weights.values()))
		score = sum(query_weights[term] * weights[term] for term in matched_terms) / (
			query_norm * document_norm
		)
		if score >= MIN_RELEVANCE_SCORE:
			passage = dict(chunk)
			passage["relevance_score"] = score
			passage["score"] = score
			scored.append((score, -index, passage))
	scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
	return [item[2] for item in scored[:top_k]]


def _passages_for_prompt(passages: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
	return [
		{
			"source": str(passage["source"]),
			"filename": str(passage.get("filename", "")),
			"content": str(passage["content"]),
			"relevance_score": passage.get("relevance_score", passage.get("score")),
		}
		for passage in passages
	]


def _normalize_flags(value: Any) -> list[str]:
	if value is None:
		return []
	if isinstance(value, str):
		text = value.strip()
		if not text or text.lower() == "none clearly identified":
			return []
		try:
			decoded = json.loads(text)
		except json.JSONDecodeError:
			return [part.strip(" \t-*•") for part in text.splitlines() if part.strip(" \t-*•")]
		if isinstance(decoded, list):
			value = decoded
		else:
			return [text]
	if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
		return [str(item).strip() for item in value if str(item).strip()]
	return [str(value).strip()] if str(value).strip() else []


def _normalize_sources(value: Any, passages: Sequence[Mapping[str, str]]) -> list[str]:
	if isinstance(value, str):
		sources = [part.strip().strip("[]") for part in value.split(",") if part.strip()]
	elif isinstance(value, Sequence):
		sources = [str(part).strip().strip("[]") for part in value if str(part).strip()]
	else:
		sources = []
	if not sources:
		sources = list(dict.fromkeys(str(passage["source"]) for passage in passages))
	return list(dict.fromkeys(sources))


def _parse_text_result(text: str) -> dict[str, Any]:
	"""Parse the SRS's labeled plain-text response format."""
	fields: dict[str, str] = {}
	current_key: str | None = None
	for line in text.splitlines():
		match = re.match(r"^\s*(Verdict|Risk score|Red flags|Explanation|Safe next step|Sources)\s*:\s*(.*)$", line, re.I)
		if match:
			current_key = match.group(1).lower()
			fields[current_key] = match.group(2).strip()
		elif current_key and line.strip():
			fields[current_key] += "\n" + line.strip()

	score_match = re.search(r"\b(\d{1,3})\b", fields.get("risk score", ""))
	if score_match is None:
		raise ValueError("AI response did not contain a valid risk score")
	flags = _normalize_flags(fields.get("red flags"))
	return {
		"risk_score": int(score_match.group(1)),
		"verdict": fields.get("verdict", ""),
		"red_flags": flags,
		"explanation": fields.get("explanation", ""),
		"safe_next_step": fields.get("safe next step", ""),
		"sources": fields.get("sources", ""),
	}


def _unwrap_ai_result(result: Any) -> dict[str, Any]:
	"""Accept a structured AI result or plain text in the SRS response format."""
	if isinstance(result, str):
		return _parse_text_result(result)
	if not isinstance(result, Mapping):
		raise ValueError("AI response must be an object or formatted text")

	# Support standard OpenAI-compatible chat-completion response envelopes.
	choices = result.get("choices")
	if isinstance(choices, Sequence) and choices:
		choice = choices[0]
		message = choice.get("message", {}) if isinstance(choice, Mapping) else {}
		if isinstance(message, Mapping) and isinstance(message.get("content"), str):
			return _parse_text_result(message["content"])

	content = result.get("content")
	if isinstance(content, str) and "risk_score" not in result:
		return _parse_text_result(content)

	return dict(result)


def _validate_analysis_result(
	result: Any,
	passages: Sequence[Mapping[str, str]],
) -> dict[str, Any]:
	data = _unwrap_ai_result(result)
	score = data.get("risk_score", data.get("score"))
	if isinstance(score, str) and score.isdecimal():
		score = int(score)
	if isinstance(score, bool) or not isinstance(score, int) or not 0 <= score <= 100:
		raise ValueError("AI response risk_score must be an integer from 0 to 100")

	verdict = data.get("verdict", data.get("user_verdict"))
	if not isinstance(verdict, str) or verdict.strip() not in _ALLOWED_VERDICTS:
		raise ValueError("AI response did not contain a supported verdict")
	flags = _normalize_flags(data.get("red_flags"))
	explanation = data.get("explanation", "")
	next_step = data.get("safe_next_step", data.get("next_step", ""))
	if not isinstance(explanation, str) or not isinstance(next_step, str):
		raise ValueError("AI response explanation and safe next step must be text")
	return {
		"status": "success",
		"risk_score": score,
		"verdict": verdict.strip(),
		"red_flags": flags,
		"explanation": explanation.strip(),
		"safe_next_step": next_step.strip(),
		"sources": _normalize_sources(data.get("sources"), passages),
		"uncertain": verdict.strip() == "Uncertain",
	}


def analyze_message(message_text: str, url: str | None = None) -> dict[str, Any]:
	"""Retrieve evidence and request a validated AI risk analysis.

	The AI module is expected to expose ``analyze_message(message_text=...,
	passages=...)``. A missing or failing integration returns a safe error object
	instead of crashing either the Streamlit app or REST API.
	"""
	try:
		message = validate_message_text(message_text)
		if url is not None:
			if not isinstance(url, str):
				raise TypeError("url must be a string")
			if len(url.strip()) > 2_048:
				raise ValueError("url must be no more than 2,048 characters")
			if url.strip():
				message = f"{message}\nURL: {url.strip()}"
				if len(message) > MAX_MESSAGE_LENGTH:
					raise ValueError(
						"Combined message text and URL must be no more than "
						f"{MAX_MESSAGE_LENGTH:,} characters"
					)
		passages = retrieve_relevant_passages(message)
		ai_function = getattr(ai, "analyze_message", None)
		if not callable(ai_function):
			return {"status": "error", "message": "AI analysis is not configured yet."}
		result = ai_function(message_text=message, passages=_passages_for_prompt(passages))
		return _validate_analysis_result(result, passages)
	except (TypeError, ValueError) as exc:
		return {"status": "error", "message": str(exc)}
	except Exception:
		return {
			"status": "error",
			"message": "Analysis is temporarily unavailable. Please try again.",
		}


def answer_safety_question(question: str) -> dict[str, Any]:
	"""Answer a scam-safety question from local documents and store chat history.

	The AI module is expected to expose ``answer_safety_question(question=...,
	passages=...)``. If retrieval finds no evidence, the backend says so without
	asking the model to invent an answer.
	"""
	try:
		clean_question = validate_message_text(question)
	except (TypeError, ValueError) as exc:
		return {"status": "error", "message": str(exc)}

	try:
		passages = retrieve_relevant_passages(clean_question)
	except Exception:
		return {
			"status": "error",
			"message": "Scam-awareness documents are temporarily unavailable.",
		}
	if not passages:
		answer = {
			"status": "success",
			"answer": "I don't know based on the provided scam-awareness documents; no relevant passage was found.",
			"sources": [],
		}
	else:
		ai_function = getattr(ai, "answer_safety_question", None)
		if not callable(ai_function):
			return {"status": "error", "message": "AI question answering is not configured yet."}
		try:
			result = ai_function(
				question=clean_question,
				passages=_passages_for_prompt(passages),
			)
			if isinstance(result, str):
				answer = {"status": "success", "answer": result.strip()}
			elif isinstance(result, Mapping):
				answer_text = result.get("answer", result.get("content"))
				if not isinstance(answer_text, str) or not answer_text.strip():
					raise ValueError("AI response did not contain an answer")
				answer = {"status": "success", "answer": answer_text.strip()}
			else:
				raise ValueError("AI response must be text or an object")
			answer["sources"] = _normalize_sources(
				result.get("sources") if isinstance(result, Mapping) else None,
				passages,
			)
		except Exception:
			return {
				"status": "error",
				"message": "The answer service is temporarily unavailable. Please try again.",
			}

	# History storage is best-effort: a database outage should not hide a valid answer.
	try:
		db.insert_chat_message("user", clean_question)
		db.insert_chat_message("assistant", answer["answer"])
	except Exception:
		answer["history_saved"] = False
	else:
		answer["history_saved"] = True
	return answer


def save_scam_report(
	message_text: str,
	risk_score: int,
	red_flags: str | Sequence[str],
	user_verdict: str,
) -> dict[str, Any]:
	"""Save an explicitly requested report using the SRS's sole AI tool.

	Returns a JSON-compatible object with ``status``, ``report_id``, and
	``message``. The caller (UI, API, or AI tool handler) must invoke this only
	after an explicit user save action or clear save request.
	"""
	try:
		message = validate_message_text(message_text)
		if isinstance(risk_score, bool) or not isinstance(risk_score, int):
			raise TypeError("risk_score must be an integer")
		if not 0 <= risk_score <= 100:
			raise ValueError("risk_score must be between 0 and 100")
		if isinstance(red_flags, str):
			flags_text = red_flags.strip()
		elif isinstance(red_flags, Sequence) and not isinstance(red_flags, (bytes, bytearray)):
			flags_text = json.dumps([str(flag) for flag in red_flags], ensure_ascii=False)
		else:
			raise TypeError("red_flags must be a string or a sequence of strings")
		if not isinstance(user_verdict, str) or not user_verdict.strip():
			raise ValueError("user_verdict must be a non-empty string")
		if user_verdict.strip() not in _ALLOWED_VERDICTS:
			raise ValueError("user_verdict must be one of the supported verdicts")

		report_id = db.insert_scam_report(
			message_text=message,
			risk_score=risk_score,
			red_flags=flags_text,
			user_verdict=user_verdict.strip(),
		)
		return {
			"status": "success",
			"report_id": report_id,
			"message": "Scam-awareness report saved successfully.",
		}
	except (TypeError, ValueError) as exc:
		return {"status": "error", "report_id": None, "message": str(exc)}
	except db.DatabaseError:
		return {
			"status": "error",
			"report_id": None,
			"message": "The report could not be saved because the database is unavailable.",
		}
	except Exception:
		return {
			"status": "error",
			"report_id": None,
			"message": "The report could not be saved. Please try again.",
		}


def get_recent_reports(limit: int = DEFAULT_REPORT_COUNT) -> dict[str, Any]:
	"""Retrieve recent reports as a JSON-compatible success/error response."""
	try:
		return {"status": "success", "reports": db.get_scam_reports(limit=limit)}
	except (TypeError, ValueError) as exc:
		return {"status": "error", "reports": [], "message": str(exc)}
	except Exception:
		return {
			"status": "error",
			"reports": [],
			"message": "Reports are temporarily unavailable.",
		}


def store_chat_message(role: str, content: str) -> dict[str, Any]:
	"""Store one chat message and return a JSON-compatible result."""
	try:
		message_id = db.insert_chat_message(role, content)
		return {"status": "success", "message_id": message_id}
	except (TypeError, ValueError) as exc:
		return {"status": "error", "message_id": None, "message": str(exc)}
	except Exception:
		return {
			"status": "error",
			"message_id": None,
			"message": "Chat history could not be saved.",
		}


def get_recent_chat_messages(limit: int = 100) -> dict[str, Any]:
	"""Retrieve recent chat messages in chronological order."""
	try:
		return {"status": "success", "messages": db.get_chat_messages(limit=limit)}
	except (TypeError, ValueError) as exc:
		return {"status": "error", "messages": [], "message": str(exc)}
	except Exception:
		return {
			"status": "error",
			"messages": [],
			"message": "Chat history is temporarily unavailable.",
		}
