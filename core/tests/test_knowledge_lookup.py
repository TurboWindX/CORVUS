"""Search-quality benchmark for turboharness.knowledge.KnowledgePack.lookup().

45 representative queries written the way an assistant asks: short keywords, multi-word phrases,
canonical IDs (exact and parent), common acronyms, and misspellings. Every expected ID is taken
directly from `knowledge/data/*.json`. The test collects and reports EVERY miss at once rather than
stopping on the first failure.
"""

from __future__ import annotations

import pytest

from turboharness.knowledge import KnowledgePack

# (source, query, expected_any_in_top_3, note)
CASES: list[tuple[str, str, set[str], str]] = [
    # --- ATT&CK: keywords & multi-word ---
    ("attack", "kerberoasting", {"T1558.003"}, "exact technique name"),
    ("attack", "as-rep roasting", {"T1558.004"}, "hyphenated sub-technique"),
    ("attack", "credential dumping lsass", {"T1003.001"}, "assistant multi-word query"),
    ("attack", "ntds", {"T1003.003"}, "short keyword"),
    ("attack", "dcsync", {"T1003.006"}, "short keyword"),
    ("attack", "pass the hash", {"T1550.002"}, "phrase"),
    ("attack", "pass the ticket", {"T1550.003"}, "phrase"),
    ("attack", "golden ticket", {"T1558.001"}, "phrase"),
    ("attack", "silver ticket", {"T1558.002"}, "phrase"),
    ("attack", "password spraying", {"T1110.003"}, "phrase"),
    ("attack", "phishing", {"T1566"}, "exact parent name"),
    ("attack", "powershell", {"T1059.001"}, "short keyword"),
    ("attack", "scheduled task", {"T1053", "T1053.005"}, "parent or sub-technique"),
    ("attack", "smb admin shares", {"T1021.002"}, "assistant shorthand"),
    ("attack", "remote desktop protocol", {"T1021.001"}, "full name"),
    ("attack", "windows management instrumentation", {"T1047"}, "full name"),
    ("attack", "domain trust discovery", {"T1482"}, "full name"),
    ("attack", "forge authentication certificates", {"T1649"}, "ADCS technique"),
    ("attack", "exploit public facing application", {"T1190"}, "hyphen-dropped query"),
    # --- ATT&CK: IDs ---
    ("attack", "T1558", {"T1558"}, "parent technique ID"),
    ("attack", "t1003.001", {"T1003.001"}, "lowercase sub-technique ID"),
    # --- WSTG: keywords & phrases ---
    ("wstg", "sql injection blind", {"WSTG-INJT-02"}, "extra qualifier after phrase"),
    ("wstg", "session fixation", {"WSTG-SESS-03"}, "exact name"),
    ("wstg", "broken object level authorization", {"WSTG-APIT-02"}, "API BOLA"),
    ("wstg", "server side request forgery", {"WSTG-INJT-16"}, "hyphen-dropped SSRF"),
    ("wstg", "insecure direct object references", {"WSTG-ATHZ-04"}, "IDOR full name"),
    ("wstg", "directory traversal", {"WSTG-ATHZ-01"}, "short phrase"),
    ("wstg", "clickjacking", {"WSTG-CLNT-08"}, "single keyword"),
    ("wstg", "json web tokens", {"WSTG-SESS-10"}, "JWT full name"),
    ("wstg", "cross origin resource sharing", {"WSTG-CLNT-07"}, "CORS full name"),
    ("wstg", "padding oracle", {"WSTG-CRYP-02"}, "crypto test"),
    ("wstg", "command injection", {"WSTG-INJT-09"}, "injection test"),
    ("wstg", "ldap injection", {"WSTG-INJT-03"}, "injection test"),
    ("wstg", "WSTG-ATHN-02", {"WSTG-ATHN-02"}, "exact WSTG ID"),
    # --- CWE: keywords, aliases & IDs ---
    ("cwe", "CWE-79", {"CWE-79"}, "exact CWE ID"),
    ("cwe", "89", {"CWE-89"}, "bare numeric CWE ID"),
    ("cwe", "sql injection", {"CWE-89"}, "alias match"),
    ("cwe", "cross site scripting", {"CWE-79"}, "hyphen-dropped alias"),
    ("cwe", "ssrf", {"CWE-918"}, "acronym alias"),
    ("cwe", "csrf", {"CWE-352"}, "acronym alias"),
    ("cwe", "xxe", {"CWE-611"}, "acronym alias"),
    ("cwe", "path traversal", {"CWE-22", "CWE-23", "CWE-24"}, "alias / name"),
    ("cwe", "deserialization untrusted data", {"CWE-502"}, "key terms"),
    ("cwe", "use after free", {"CWE-416"}, "exact name"),
    ("cwe", "open redirect", {"CWE-601"}, "common name"),
    # --- Misspellings (1-2 edit typos an assistant/user may type) ---
    ("attack", "kerberoastng", {"T1558.003"}, "1-char omission typo"),
    ("attack", "passwrd spraying", {"T1110.003"}, "1-char omission typo"),
    ("wstg", "clickjakcing", {"WSTG-CLNT-08"}, "transposition typo"),
    ("cwe", "deserialzation", {"CWE-502"}, "1-char omission typo"),
    ("cwe", "sqli", {"CWE-89"}, "common abbreviation"),
    # --- Acronyms & hyphen-dropped queries across packs ---
    ("wstg", "xss", {"WSTG-CLNT-01"}, "acronym against WSTG title"),
    ("wstg", "csrf", {"WSTG-SESS-05"}, "initialism against WSTG title"),
    ("wstg", "bola", {"WSTG-APIT-02"}, "API initialism"),
    ("cwe", "hardcoded password", {"CWE-259", "CWE-798"}, "joined hyphenated word"),
    ("attack", "adcs", {"T1649"}, "AD CS abbreviation"),
]


@pytest.fixture(scope="module")
def pack() -> KnowledgePack:
    return KnowledgePack()


def test_knowledge_lookup_top_three_accuracy(pack: KnowledgePack) -> None:
    """Every benchmark query must return at least one expected entry in the top 3."""
    assert len(CASES) >= 40
    misses: list[str] = []
    for source, query, expected, note in CASES:
        hits = pack.lookup(source, query, limit=3)
        got = [h.id for h in hits]
        if not (set(got) & expected):
            misses.append(
                f"[{source}] {query!r} ({note}): expected any of {sorted(expected)}, got {got}"
            )
    assert not misses, f"{len(misses)}/{len(CASES)} queries missed top 3:\n" + "\n".join(misses)
