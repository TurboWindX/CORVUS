"""The embedded knowledge pack: loading, lookup and finding citations."""

from __future__ import annotations

import pytest

from turboharness.knowledge import KnowledgeError, KnowledgePack


@pytest.fixture(scope="module")
def pack() -> KnowledgePack:
    return KnowledgePack()


def test_pack_loaded_with_expected_scale(pack: KnowledgePack) -> None:
    counts = pack.counts()
    # The committed pack: ATT&CK techniques, WSTG tests, CWE weaknesses.
    assert counts["attack"] > 500
    assert counts["wstg"] > 100
    assert counts["cwe"] > 500
    for source in ("attack", "wstg", "cwe"):
        assert pack.version()[source]["count"] == counts[source]


def test_lookup_by_exact_id(pack: KnowledgePack) -> None:
    hits = pack.lookup("cwe", "CWE-79")
    assert hits[0].id == "CWE-79"
    assert "neutralization" in hits[0].name.lower()
    assert "web page" in hits[0].description.lower()


def test_lookup_id_is_case_and_bareword_insensitive(pack: KnowledgePack) -> None:
    assert pack.lookup("cwe", "79")[0].id == "CWE-79"
    assert pack.lookup("attack", "t1190")[0].id == "T1190"


def test_parent_technique_returns_subtechniques(pack: KnowledgePack) -> None:
    hits = pack.lookup("attack", "T1059", limit=20)
    ids = {h.id for h in hits}
    assert "T1059" in ids
    assert any(i.startswith("T1059.") for i in ids)


def test_keyword_search_ranks_name_hits(pack: KnowledgePack) -> None:
    hits = pack.lookup("cwe", "sql injection")
    assert hits, "expected a keyword match"
    assert any("sql" in h.name.lower() for h in hits)


def test_common_names_from_aliases_rank_first(pack: KnowledgePack) -> None:
    # The formal CWE names omit these phrases; aliases carry them and must win.
    assert pack.lookup("cwe", "sql injection")[0].id == "CWE-89"
    assert pack.lookup("cwe", "xss")[0].id == "CWE-79"
    assert "XSS" in pack.resolve("CWE-79").aliases


def test_limit_is_clamped(pack: KnowledgePack) -> None:
    assert len(pack.lookup("cwe", "injection", limit=999)) <= 20
    assert len(pack.lookup("cwe", "injection", limit=0)) >= 1


def test_bad_source_and_empty_query(pack: KnowledgePack) -> None:
    with pytest.raises(KnowledgeError):
        pack.lookup("nope", "x")
    with pytest.raises(KnowledgeError):
        pack.lookup("cwe", "   ")


def test_resolve_routes_by_shape(pack: KnowledgePack) -> None:
    assert pack.resolve("CWE-79").source == "cwe"
    assert pack.resolve("T1190").source == "attack"
    assert pack.resolve("WSTG-ATHN-01").source == "wstg"


def test_resolve_rejects_unknown_and_malformed(pack: KnowledgePack) -> None:
    with pytest.raises(KnowledgeError):
        pack.resolve("not-an-id")
    with pytest.raises(KnowledgeError):
        pack.resolve("CWE-99999999")  # well-formed shape, absent from the pack
