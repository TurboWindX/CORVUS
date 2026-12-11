"""Embedded, versioned security taxonomy pack: ATT&CK, OWASP WSTG, CWE.

A small read-only reference the brain can plan against and cite in findings by
stable identifier.  It is loaded from committed JSON under this package and
never touches the network at runtime; rebuild the data with
``scripts/knowledge/build.py``.

This is deliberately not a RAG dump, a training corpus or a feed of daily data
(CISA KEV, NVD, OSV).  It is a fixed vocabulary: ids, names and short
descriptions, so a finding can say "CWE-79" and the program can confirm that id
really exists in a known pack version.
"""

from __future__ import annotations

import functools
import json
import re
from dataclasses import dataclass
from pathlib import Path

_DATA = Path(__file__).parent / "data"

# The three taxonomies, in the order answers prefer when a query is ambiguous.
SOURCES = ("attack", "wstg", "cwe")

# Shape of a canonical id per source, used both to route a bare id in lookup and
# to tell which pack a finding reference belongs to.
_ID_SHAPE = {
    "attack": re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE),
    "wstg": re.compile(r"^WSTG-[A-Z]+-\d{2}$", re.IGNORECASE),
    "cwe": re.compile(r"^CWE-\d+$", re.IGNORECASE),
}

_WORD = re.compile(r"[a-z0-9]+")
_MAX_LIMIT = 20

# Common security abbreviations whose spelling is not a plain initialism of the formal name.
_ABBREV: dict[str, tuple[str, ...]] = {
    "xss": ("cross", "site", "scripting"),
    "sqli": ("sql", "injection"),
    "xxe": ("xml", "external", "entity"),
    "rce": ("remote", "code", "execution"),
    "lfi": ("local", "file", "inclusion"),
    "adcs": ("authentication", "certificates"),
}


def _damerau_within(a: str, b: str, limit: int) -> bool:
    """True when optimal string alignment distance (insert/delete/sub/adjacent swap) <= limit."""
    if abs(len(a) - len(b)) > limit:
        return False
    la, lb = len(a), len(b)
    prev2 = list(range(lb + 1))
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        curr = [i] + [0] * lb
        row_min = i
        ca = a[i - 1]
        for j in range(1, lb + 1):
            cb = b[j - 1]
            cost = 0 if ca == cb else 1
            val = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                val = min(val, prev2[j - 2] + 1)
            curr[j] = val
            if val < row_min:
                row_min = val
        if row_min > limit:
            return False
        prev2, prev = prev, curr
    return prev[lb] <= limit


def _initialisms(words: list[str]) -> set[str]:
    """Contiguous 3..5-word initialisms of a title (e.g. 'cross site request forgery' -> 'csrf',
    'api broken object level authorization' -> 'abola', 'bola')."""
    out: set[str] = set()
    n = len(words)
    for size in (3, 4, 5):
        if n < size:
            break
        for i in range(n - size + 1):
            out.add("".join(w[0] for w in words[i : i + size]))
    return out


def _joined_pairs(words: list[str]) -> set[str]:
    """Adjacent word pairs concatenated (e.g. ['hard', 'coded'] -> 'hardcoded')."""
    return {words[i] + words[i + 1] for i in range(len(words) - 1)}


class KnowledgeError(ValueError):
    pass


@dataclass(frozen=True)
class Entry:
    source: str
    id: str
    name: str
    category: str
    description: str
    truncated: bool
    url: str
    aliases: tuple[str, ...] = ()  # common names (CWE "Alternate Terms"): XSS, SQLi

    def as_dict(self) -> dict:
        out = {
            "source": self.source,
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "truncated": self.truncated,
            "url": self.url,
        }
        if self.aliases:
            out["aliases"] = list(self.aliases)
        return out


def _sort_id(entry: Entry) -> int:
    """Numeric tiebreak so CWE-89 beats CWE-564, not the reverse of string order."""
    digits = re.sub(r"\D", "", entry.id)
    return int(digits) if digits else 0


def _canonical(source: str, raw_id: str) -> str:
    """Upper-case form used as the stable identifier and index key."""
    text = raw_id.strip().upper()
    if source == "cwe" and text.isdigit():
        return f"CWE-{text}"
    return text


class KnowledgePack:
    """Loads the committed JSON once and answers id and keyword lookups."""

    def __init__(self, data_dir: Path = _DATA) -> None:
        self._entries: dict[str, list[Entry]] = {}
        self._index: dict[tuple[str, str], Entry] = {}
        self.meta: dict = {}

        sources_file = data_dir / "sources.json"
        if sources_file.is_file():
            self.meta = json.loads(sources_file.read_text(encoding="utf-8"))

        for source in SOURCES:
            path = data_dir / f"{source}.json"
            entries: list[Entry] = []
            if path.is_file():
                for row in json.loads(path.read_text(encoding="utf-8")):
                    entry = Entry(
                        source=source,
                        id=_canonical(source, str(row["id"])),
                        name=str(row.get("name", "")),
                        category=str(row.get("category", "")),
                        description=str(row.get("description", "")),
                        truncated=bool(row.get("truncated", False)),
                        url=str(row.get("url", "")),
                        aliases=tuple(str(a) for a in row.get("aliases", [])),
                    )
                    entries.append(entry)
                    self._index[(source, entry.id)] = entry
            self._entries[source] = entries

    # -- introspection -------------------------------------------------------

    def counts(self) -> dict[str, int]:
        return {source: len(entries) for source, entries in self._entries.items()}

    def version(self) -> dict:
        """Per-source provenance (url, license, retrieved date, count)."""
        return self.meta

    # -- lookup --------------------------------------------------------------

    def lookup(self, source: str, query: str, limit: int = 5) -> list[Entry]:
        source = source.strip().lower()
        if source not in SOURCES:
            raise KnowledgeError(f"source must be one of {', '.join(SOURCES)}")
        query = query.strip()
        if not query:
            raise KnowledgeError("query is required: an id (T1190, CWE-79) or keywords")
        limit = max(1, min(int(limit), _MAX_LIMIT))
        entries = self._entries.get(source, [])
        if not entries:
            raise KnowledgeError(f"the {source} pack is empty; rebuild it with scripts/knowledge/build.py")

        # An id-shaped query: exact first, then ids that start with it (a parent
        # technique matching its sub-techniques). A bare number is read as a CWE id.
        is_id = bool(_ID_SHAPE[source].match(query)) or (source == "cwe" and query.isdigit())
        if is_id:
            wanted = _canonical(source, query)
            exact = self._index.get((source, wanted))
            hits = [exact] if exact else []
            prefix = f"{wanted}."
            hits += [e for e in entries if e.id.startswith(prefix)]
            if hits:
                return hits[:limit]
            # fall through to keyword search when the id is unknown

        tokens = _WORD.findall(query.lower())
        if not tokens:
            raise KnowledgeError("query has no searchable words")
        expanded: list[str] = []
        for tok in tokens:
            if tok in _ABBREV:
                expanded.extend(_ABBREV[tok])
        phrase = " ".join(tokens)
        expanded_phrase = " ".join(expanded) if expanded else ""
        scored: list[tuple[int, int, Entry]] = []
        for entry in entries:
            name = entry.name.lower()
            name_words = _WORD.findall(name)
            name_word_set = set(name_words)
            name_norm = " ".join(name_words)
            alias_norms = [" ".join(_WORD.findall(a.lower())) for a in entry.aliases]
            aliases = " ".join(alias_norms)
            alias_words = _WORD.findall(aliases)
            alias_word_set = set(alias_words)
            title_words = name_word_set | alias_word_set
            title_joined = _joined_pairs(name_words) | _joined_pairs(alias_words)
            title_inits = _initialisms(name_words)
            desc = entry.description.lower()
            cat = entry.category.lower()

            score = 0
            matched_tokens = 0
            for token in tokens:
                hit = False
                if token in title_words or token in title_joined or token in title_inits:
                    score += 5
                    hit = True
                elif token in name or token in aliases:
                    score += 3
                    hit = True
                if token in cat:
                    score += 2
                    hit = True
                if token in desc:
                    score += 1
                    hit = True
                # Fuzzy fallback on title/alias words for misspellings (length >= 5)
                if not hit and len(token) >= 5:
                    tol = 2 if len(token) >= 8 else 1
                    if any(
                        len(w) >= 4 and _damerau_within(token, w, tol)
                        for w in title_words
                    ):
                        score += 4
                        hit = True
                if hit:
                    matched_tokens += 1

            # Reward expanded standard abbreviations (e.g. xss -> cross site scripting)
            if expanded:
                exp_hits = sum(1 for t in expanded if t in title_words or t in name_norm or t in aliases)
                if exp_hits == len(expanded):
                    score += 8
                elif exp_hits:
                    score += exp_hits * 2
                if expanded_phrase and (expanded_phrase in name_norm or expanded_phrase in aliases):
                    score += 8

            # Reward matching all query tokens on multi-word queries
            if len(tokens) > 1 and matched_tokens == len(tokens):
                score += 4

            # Exact title/alias match beats partial/substring matches (e.g. Phishing > Internal Spearphishing)
            if phrase == name_norm or phrase in alias_norms:
                score += 10
            elif len(tokens) > 1:
                if phrase in name_norm or phrase in aliases:
                    score += 6
                elif phrase in desc:
                    score += 2

            if score:
                scored.append((score, _sort_id(entry), entry))
        scored.sort(key=lambda t: (-t[0], t[1]))
        return [entry for _, _, entry in scored[:limit]]

    # -- finding references --------------------------------------------------

    def source_of(self, reference: str) -> str | None:
        """Which pack a reference id belongs to, by its shape."""
        text = reference.strip()
        for source, shape in _ID_SHAPE.items():
            if shape.match(text):
                return source
        return None

    def resolve(self, reference: str) -> Entry:
        """Return the entry for a reference id, or raise if it is not in the pack.

        Used to keep a finding's citations honest: an id a finding points at must
        exist in a known pack version, just as its evidence quotes must exist in
        real tool output.
        """
        source = self.source_of(reference)
        if source is None:
            raise KnowledgeError(
                f"{reference!r} is not a recognizable id "
                "(expected T1190, WSTG-ATHN-01 or CWE-79)"
            )
        entry = self._index.get((source, _canonical(source, reference)))
        if entry is None:
            raise KnowledgeError(f"{reference!r} is not in the {source} pack")
        return entry


@functools.lru_cache(maxsize=4)
def _load(data_dir: Path) -> KnowledgePack:
    return KnowledgePack(data_dir)


def default_pack(data_dir: Path = _DATA) -> KnowledgePack:
    """The shared, read-only pack, parsed once per data dir for the whole process.

    The committed pack never changes at runtime, so every engagement can share one
    immutable instance instead of re-reading ~0.9 MB of JSON on each Harness build.
    """
    return _load(data_dir.resolve())
