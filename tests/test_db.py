import sqlite3
from datetime import datetime

import pytest

import db


@pytest.fixture
def test_db(tmp_path):
    """Create a separate temporary database for each test."""
    database_path = tmp_path / "test_project.db"
    db.initialize_database(database_path)
    return database_path


def test_database_tables_created(test_db):
    connection = sqlite3.connect(test_db)

    tables = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
    }

    connection.close()

    assert "chat_messages" in tables
    assert "scam_reports" in tables


def test_insert_and_get_chat_message(test_db):
    message_id = db.insert_chat_message(
        "user", "Is this message a scam?", test_db
    )

    messages = db.get_chat_messages(db_path=test_db)

    assert message_id > 0
    assert len(messages) == 1
    assert messages[0]["role"] == "user"
    assert messages[0]["content"] == "Is this message a scam?"


def test_chat_messages_are_chronological(test_db):
    db.insert_chat_message("user", "First message", test_db)
    db.insert_chat_message("assistant", "Second message", test_db)

    messages = db.get_chat_messages(db_path=test_db)

    assert messages[0]["content"] == "First message"
    assert messages[1]["content"] == "Second message"


def test_chat_message_has_utc_timestamp(test_db):
    db.insert_chat_message("user", "Hello", test_db)

    messages = db.get_chat_messages(db_path=test_db)
    timestamp = datetime.fromisoformat(messages[0]["created_at"])

    assert timestamp.tzinfo is not None
    assert timestamp.utcoffset().total_seconds() == 0


def test_invalid_chat_role(test_db):
    with pytest.raises(ValueError):
        db.insert_chat_message("admin", "Hello", test_db)


def test_insert_and_get_scam_report(test_db):
    report_id = db.insert_scam_report(
        message_text="Your bank account will be blocked!",
        risk_score=95,
        red_flags="Urgent threat, suspicious link",
        user_verdict="Likely scam",
        db_path=test_db,
    )

    report = db.get_scam_report(report_id, test_db)

    assert report is not None
    assert report["risk_score"] == 95
    assert report["user_verdict"] == "Likely scam"
    assert report["message_text"] == "Your bank account will be blocked!"


@pytest.mark.parametrize("score", [-1, 101])
def test_invalid_risk_score(score, test_db):
    with pytest.raises(ValueError):
        db.insert_scam_report(
            "Suspicious message",
            score,
            "Urgency",
            "Likely scam",
            test_db,
        )


def test_boolean_risk_score_rejected(test_db):
    with pytest.raises(TypeError):
        db.insert_scam_report(
            "Suspicious message",
            True,
            "Urgency",
            "Likely scam",
            test_db,
        )


def test_empty_report_rejected(test_db):
    with pytest.raises(ValueError):
        db.insert_scam_report(
            "",
            50,
            "",
            "Uncertain",
            test_db,
        )


def test_report_message_over_10000_characters_rejected(test_db):
    with pytest.raises(ValueError):
        db.insert_scam_report(
            "A" * 10001,
            50,
            "",
            "Uncertain",
            test_db,
        )


def test_get_recent_reports(test_db):
    db.insert_scam_report(
        "First message", 40, "Some flags", "Needs caution", test_db
    )
    db.insert_scam_report(
        "Second message", 90, "Suspicious link", "Likely scam", test_db
    )

    reports = db.get_scam_reports(db_path=test_db)

    assert len(reports) == 2
    assert reports[0]["message_text"] == "Second message"
    assert reports[1]["message_text"] == "First message"


def test_nonexistent_report_returns_none(test_db):
    assert db.get_scam_report(999, test_db) is None


def test_invalid_history_limit(test_db):
    with pytest.raises(ValueError):
        db.get_chat_messages(limit=0, db_path=test_db)


def test_invalid_report_limit(test_db):
    with pytest.raises(ValueError):
        db.get_scam_reports(limit=0, db_path=test_db)
