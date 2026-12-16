"""SQLite initialization and parameterized data access for PROJECT TRAP."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


DB_PATH = Path(__file__).resolve().parent / "project_trap.db"
DEFAULT_HISTORY_LIMIT = 100
DEFAULT_REPORT_LIMIT = 50


class DatabaseError(RuntimeError):
	"""Raised when a SQLite operation fails."""


def _utc_timestamp() -> str:
	"""Return the current UTC time as an ISO 8601 string."""
	return datetime.now(timezone.utc).isoformat()


def _validate_limit(limit: int) -> None:
	if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
		raise ValueError("limit must be a positive integer")


def get_connection(db_path: str | Path = DB_PATH) -> sqlite3.Connection:
	"""Open a SQLite connection with row access by column name.

	The default database is stored beside this module, regardless of the
	process's current working directory. Callers are responsible for closing
	the returned connection.
	"""
	path = Path(db_path).expanduser().resolve()
	path.parent.mkdir(parents=True, exist_ok=True)
	try:
		connection = sqlite3.connect(path, timeout=10.0)
	except sqlite3.Error as exc:
		raise DatabaseError(f"Could not connect to SQLite database at {path}") from exc
	connection.row_factory = sqlite3.Row
	return connection


def initialize_database(db_path: str | Path = DB_PATH) -> None:
	"""Create the database tables if they do not already exist."""
	try:
		with closing(get_connection(db_path)) as connection:
			with connection:
				connection.execute(
					"""
					CREATE TABLE IF NOT EXISTS chat_messages (
						id INTEGER PRIMARY KEY AUTOINCREMENT,
						role TEXT NOT NULL,
						content TEXT NOT NULL,
						created_at TEXT NOT NULL
					)
					"""
				)
				connection.execute(
					"""
					CREATE TABLE IF NOT EXISTS scam_reports (
						id INTEGER PRIMARY KEY AUTOINCREMENT,
						message_text TEXT NOT NULL,
						risk_score INTEGER NOT NULL,
						red_flags TEXT NOT NULL,
						user_verdict TEXT NOT NULL,
						created_at TEXT NOT NULL
					)
					"""
				)
	except sqlite3.Error as exc:
		raise DatabaseError("Could not initialize the SQLite database") from exc


def insert_chat_message(role: str, content: str, db_path: str | Path = DB_PATH) -> int:
	"""Insert a user or assistant chat message and return its database ID."""
	if not isinstance(role, str):
		raise TypeError("role must be a string")
	if role not in {"user", "assistant"}:
		raise ValueError("role must be 'user' or 'assistant'")
	if not isinstance(content, str):
		raise TypeError("content must be a string")

	initialize_database(db_path)
	try:
		with closing(get_connection(db_path)) as connection:
			with connection:
				cursor = connection.execute(
					"INSERT INTO chat_messages (role, content, created_at) VALUES (?, ?, ?)",
					(role, content, _utc_timestamp()),
				)
				return int(cursor.lastrowid)
	except sqlite3.Error as exc:
		raise DatabaseError("Could not insert chat message") from exc


def get_chat_messages(
	limit: int = DEFAULT_HISTORY_LIMIT,
	db_path: str | Path = DB_PATH,
) -> list[dict[str, Any]]:
	"""Return the most recent chat messages in chronological order."""
	_validate_limit(limit)
	initialize_database(db_path)
	try:
		with closing(get_connection(db_path)) as connection:
			rows = connection.execute(
				"""
				SELECT id, role, content, created_at
				FROM chat_messages
				WHERE id IN (
					SELECT id FROM chat_messages ORDER BY id DESC LIMIT ?
				)
				ORDER BY id ASC
				""",
				(limit,),
			).fetchall()
	except sqlite3.Error as exc:
		raise DatabaseError("Could not retrieve chat messages") from exc
	return [dict(row) for row in rows]


def insert_scam_report(
	message_text: str,
	risk_score: int,
	red_flags: str | None,
	user_verdict: str,
	db_path: str | Path = DB_PATH,
) -> int:
	"""Insert a validated scam report and return its database ID."""
	if not isinstance(message_text, str) or not message_text.strip():
		raise ValueError("message_text must be a non-empty string")
	if len(message_text) > 10_000:
		raise ValueError("message_text must be at most 10,000 characters")
	if isinstance(risk_score, bool) or not isinstance(risk_score, int):
		raise TypeError("risk_score must be an integer")
	if not 0 <= risk_score <= 100:
		raise ValueError("risk_score must be between 0 and 100")
	if red_flags is not None and not isinstance(red_flags, str):
		raise TypeError("red_flags must be a string or None")
	if not isinstance(user_verdict, str) or not user_verdict.strip():
		raise ValueError("user_verdict must be a non-empty string")

	initialize_database(db_path)
	try:
		with closing(get_connection(db_path)) as connection:
			with connection:
				cursor = connection.execute(
					"""
					INSERT INTO scam_reports
						(message_text, risk_score, red_flags, user_verdict, created_at)
					VALUES (?, ?, ?, ?, ?)
					""",
					(
						message_text,
						risk_score,
						red_flags or "",
						user_verdict,
						_utc_timestamp(),
					),
				)
				return int(cursor.lastrowid)
	except sqlite3.Error as exc:
		raise DatabaseError("Could not insert scam report") from exc


def get_scam_report(report_id: int, db_path: str | Path = DB_PATH) -> dict[str, Any] | None:
	"""Return one report by ID, or None when no report has that ID."""
	if isinstance(report_id, bool) or not isinstance(report_id, int) or report_id < 1:
		raise ValueError("report_id must be a positive integer")

	initialize_database(db_path)
	try:
		with closing(get_connection(db_path)) as connection:
			row = connection.execute(
				"""
				SELECT id, message_text, risk_score, red_flags, user_verdict, created_at
				FROM scam_reports
				WHERE id = ?
				""",
				(report_id,),
			).fetchone()
	except sqlite3.Error as exc:
		raise DatabaseError(f"Could not retrieve scam report {report_id}") from exc
	return dict(row) if row is not None else None


def get_scam_reports(
	limit: int = DEFAULT_REPORT_LIMIT,
	db_path: str | Path = DB_PATH,
) -> list[dict[str, Any]]:
	"""Return recent scam reports, newest first."""
	_validate_limit(limit)
	initialize_database(db_path)
	try:
		with closing(get_connection(db_path)) as connection:
			rows = connection.execute(
				"""
				SELECT id, message_text, risk_score, red_flags, user_verdict, created_at
				FROM scam_reports
				ORDER BY id DESC
				LIMIT ?
				""",
				(limit,),
			).fetchall()
	except sqlite3.Error as exc:
		raise DatabaseError("Could not retrieve scam reports") from exc
	return [dict(row) for row in rows]


# Ensure a usable database exists as soon as the module is imported. Public
# operations also initialize their target database, which supports test paths.
initialize_database()
