from pathlib import Path

import pytest

import backend


def test_load_documents_preserves_source_filename_and_text(tmp_path):
    (tmp_path / "scam_samples.txt").write_text(
        "Urgent fee requested for a fictional internship.", encoding="utf-8"
    )

    documents = backend.load_documents(
        tmp_path, documents=(("scam_samples.txt", "Scam Sample"),)
    )

    assert documents == [
        {
            "source": "Scam Sample",
            "filename": "scam_samples.txt",
            "text": "Urgent fee requested for a fictional internship.",
        }
    ]


def test_load_documents_skips_missing_and_unreadable_files(tmp_path, monkeypatch):
    (tmp_path / "bad.txt").write_bytes(b"\xff\xfe")
    documents = backend.load_documents(
        tmp_path,
        documents=(("missing.txt", "Missing"), ("bad.txt", "Unreadable")),
    )
    assert documents == []


def test_load_documents_skips_comment_only_placeholder(tmp_path):
    (tmp_path / "placeholder.txt").write_text(
        "# Knowledge-base content will be added later.\n", encoding="utf-8"
    )
    assert backend.load_documents(
        tmp_path, documents=(("placeholder.txt", "Guide"),)
    ) == []


def test_chunk_document_respects_size_and_metadata():
    document = {
        "source": "Guide",
        "filename": "guide.txt",
        "text": "Urgency can be a warning sign. Verify the sender independently. " * 8,
    }

    chunks = backend.chunk_document(document, chunk_size=90, chunk_overlap=15)

    assert len(chunks) > 1
    assert all(len(chunk["content"]) <= 90 for chunk in chunks)
    assert all(chunk["source"] == "Guide" for chunk in chunks)
    assert all(chunk["filename"] == "guide.txt" for chunk in chunks)
    assert "Verify the sender independently." in " ".join(
        chunk["content"] for chunk in chunks
    )


def test_chunk_document_preserves_overlap():
    text = "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu"
    chunks = backend.chunk_document(
        {"source": "FAQ", "filename": "faq.txt", "text": text},
        chunk_size=30,
        chunk_overlap=10,
    )

    assert len(chunks) > 1
    assert any(
        set(first["content"].split()).intersection(second["content"].split())
        for first, second in zip(chunks, chunks[1:])
    )


def test_chunk_document_validates_chunk_configuration():
    with pytest.raises(ValueError):
        backend.chunk_document({"text": "text"}, chunk_size=0)
    with pytest.raises(ValueError):
        backend.chunk_document({"text": "text"}, chunk_size=10, chunk_overlap=10)


def test_retrieval_returns_relevance_and_source_metadata(monkeypatch):
    passages = [
        {
            "source": "Guide",
            "filename": "scam_red_flags_guide.txt",
            "content": "Urgency and upfront payment are scam warning signs.",
        }
    ]
    monkeypatch.setattr(backend, "_read_document_chunks", lambda: passages)

    results = backend.retrieve_relevant_passages("urgency upfront payment")

    assert len(results) == 1
    assert results[0]["source"] == "Guide"
    assert results[0]["filename"] == "scam_red_flags_guide.txt"
    assert results[0]["content"] == passages[0]["content"]
    assert results[0]["relevance_score"] > 0
    assert results[0]["score"] == results[0]["relevance_score"]


def test_retrieval_ranks_best_match_first(monkeypatch):
    passages = [
        {
            "source": "FAQ",
            "filename": "faq.txt",
            "content": "A normal message asks you to review the application.",
        },
        {
            "source": "Guide",
            "filename": "scam_red_flags_guide.txt",
            "content": "Urgent payment fee requests are warning signs; verify the sender.",
        },
    ]
    monkeypatch.setattr(backend, "_read_document_chunks", lambda: passages)

    results = backend.retrieve_relevant_passages("urgent payment fee scam", top_k=2)

    assert len(results) == 1
    assert results[0]["source"] == "Guide"


def test_retrieval_empty_query_and_stopwords_return_no_results(monkeypatch):
    monkeypatch.setattr(backend, "_read_document_chunks", lambda: [])
    assert backend.retrieve_relevant_passages("") == []
    assert backend.retrieve_relevant_passages("the and is") == []


def test_retrieval_validates_top_k_and_chunk_parameters():
    with pytest.raises(ValueError):
        backend.retrieve_relevant_passages("scam", top_k=0)
    with pytest.raises(ValueError):
        backend.retrieve_relevant_passages("scam", top_k=True)
    with pytest.raises(ValueError):
        backend.retrieve_relevant_passages("scam", chunk_size=10, chunk_overlap=10)


def test_retrieval_handles_missing_and_empty_knowledge_base(tmp_path, monkeypatch):
    monkeypatch.setattr(backend, "DATA_DIR", tmp_path)
    assert backend.retrieve_relevant_passages("scam warning") == []

    (tmp_path / "scam_samples.txt").write_text(" \n", encoding="utf-8")
    assert backend.retrieve_relevant_passages("scam warning") == []


def test_retrieval_returns_no_irrelevant_match(monkeypatch):
    monkeypatch.setattr(
        backend,
        "_read_document_chunks",
        lambda: [
            {
                "source": "FAQ",
                "filename": "faq.txt",
                "content": "Verify a job offer through official company contact details.",
            }
        ],
    )
    assert backend.retrieve_relevant_passages("volcano astronomy") == []


def test_analyze_message_passes_retrieved_passages_to_ai(monkeypatch):
    passages = [
        {
            "source": "Guide",
            "filename": "scam_red_flags_guide.txt",
            "content": "Upfront fees can be a warning sign.",
            "relevance_score": 0.8,
        }
    ]
    received = {}
    monkeypatch.setattr(backend, "retrieve_relevant_passages", lambda query: passages)

    def fake_analyze_message(**kwargs):
        received.update(kwargs)
        return {
            "risk_score": 70,
            "verdict": "Needs caution",
            "red_flags": ["Upfront fee"],
            "explanation": "The fee request warrants verification.",
            "safe_next_step": "Verify with the employer independently.",
        }

    monkeypatch.setattr(backend.ai, "analyze_message", fake_analyze_message, raising=False)

    result = backend.analyze_message("Pay a fee for this fictional role")

    assert result["status"] == "success"
    assert received["passages"][0]["filename"] == "scam_red_flags_guide.txt"
    assert received["passages"][0]["relevance_score"] == 0.8
    assert result["sources"] == ["Guide"]


def test_answer_question_uses_retrieval_and_returns_source(monkeypatch):
    passages = [
        {
            "source": "FAQ",
            "filename": "faq.txt",
            "content": "Use an independently located official contact channel.",
            "relevance_score": 0.6,
        }
    ]
    monkeypatch.setattr(backend, "retrieve_relevant_passages", lambda query: passages)
    monkeypatch.setattr(
        backend.ai,
        "answer_safety_question",
        lambda **kwargs: {"answer": "Verify through official contact details."},
        raising=False,
    )
    monkeypatch.setattr(backend.db, "insert_chat_message", lambda role, content: 1)

    result = backend.answer_safety_question("How do I verify a job offer?")

    assert result["status"] == "success"
    assert result["sources"] == ["FAQ"]
    assert result["history_saved"] is True


def test_answer_question_says_unknown_when_no_passage_matches(monkeypatch):
    monkeypatch.setattr(backend, "retrieve_relevant_passages", lambda query: [])
    monkeypatch.setattr(
        backend.ai,
        "answer_safety_question",
        lambda **kwargs: pytest.fail("AI should not be called without evidence"),
        raising=False,
    )
    monkeypatch.setattr(backend.db, "insert_chat_message", lambda role, content: 1)

    result = backend.answer_safety_question("What unrelated fact is missing?")

    assert result["status"] == "success"
    assert "don't know" in result["answer"]
    assert result["sources"] == []


def test_document_constants_cover_all_srs_knowledge_files():
    assert {filename for filename, _ in backend.DOCUMENTS} == {
        "scam_samples.txt",
        "legitimate_samples.txt",
        "scam_red_flags_guide.txt",
        "faq.txt",
    }
