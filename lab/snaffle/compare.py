"""Compare what the two share classifiers wrote about the same share server, line by line.

    python compare.py <old tool's tsv> <CORVUS's tsv> [--table <file>]

A line is compared as (triage, rule, kind, UNC path): the time is the moment each tool happened to
look, and the size and the last-write time are the server's. The text around a match is compared as
well, where both tools wrote one. Lines only one tool wrote are listed and classed. A difference is
EXPECTED when it is one of the two below, each seen and explained on the lab share server; any
other difference fails the run. With --table, a normalized table of every line is written (triage,
rule, kind, path, text, who wrote it): the golden file, lab/snaffle/golden.tsv.

Why there are differences at all: the old tool carries a copy of Snaffler's rule set inside its
own code, frozen at some earlier moment, while CORVUS's reads Snaffler's rule files at commit
50ed783. Of the 88 rule names, the embedded copy has 81; and a name both have may not hold the
same patterns.
"""

from __future__ import annotations

import collections
import sys

# (rule, the end of the path) -> why the old tool does not write this line
EXPECTED = {
    ("KeepVMDisksByExtension", ".vmdk"): "a rule Snaffler added since the old tool's rule set was frozen",
    ("KeepPassOrKeyInCode", "unattend.xml"): "Snaffler gave this rule a pattern for a password inside an XML "
                                             "element since then; the embedded copy does not have it",
}


def read(path: str) -> list[list[str]]:
    rows = []
    with open(path, encoding="utf-8", errors="replace", newline="") as handle:
        for raw in handle:
            raw = raw.rstrip("\r\n")
            if not raw:
                continue
            parts = raw.split("\t")
            if parts[0] == "ERROR" or len(parts) < 9 or parts[4] != "R":
                continue
            rows.append(parts)
    return rows


def key(parts: list[str]) -> tuple:
    return parts[2], parts[3], parts[1], parts[8]


def why_expected(k: tuple) -> str:
    for (rule, ending), why in EXPECTED.items():
        if k[1] == rule and k[3].lower().endswith(ending.lower()):
            return why
    return ""


def main() -> int:
    old_path, new_path = sys.argv[1], sys.argv[2]
    old, new = read(old_path), read(new_path)
    old_keys = collections.Counter(map(key, old))
    new_keys = collections.Counter(map(key, new))
    both = old_keys & new_keys
    only_old, only_new = old_keys - new_keys, new_keys - old_keys
    print("old tool: %d lines | CORVUS's: %d lines | the same (triage, rule, kind, path): %d" % (
        len(old), len(new), sum(both.values())))
    texts = {old_path: collections.defaultdict(set), new_path: collections.defaultdict(set)}
    for name, rows in ((old_path, old), (new_path, new)):
        for parts in rows:
            texts[name][key(parts)].add("\t".join(parts[9:]))
    same_text = sum(1 for k in both.elements() if texts[old_path][k] == texts[new_path][k])
    print("of those, the same text around the match: %d of %d" % (same_text, sum(both.values())))
    other_text = sorted({k for k in both if texts[old_path][k] != texts[new_path][k]})
    for k in other_text:
        print("   TEXT DIFFERS:", k, "|", sorted(texts[old_path][k])[:1], "|", sorted(texts[new_path][k])[:1])
    expected = [k for k in sorted(only_new) if why_expected(k)]
    unexpected_new = [k for k in sorted(only_new) if not why_expected(k)]
    for k in expected:
        print("   only CORVUS's, expected (%s):" % why_expected(k), k)
    for k in unexpected_new:
        print("   ONLY CORVUS'S, not expected:", k, "x%d" % only_new[k])
    for k in sorted(only_old):
        print("   ONLY THE OLD TOOL'S:", k, "x%d" % only_old[k])
    rules_old = sorted({p[3] for p in old})
    rules_new = sorted({p[3] for p in new})
    print("rules each wrote: %d | %d | the same names: %d" % (len(rules_old), len(rules_new), len(set(rules_old) & set(rules_new))))
    if "--table" in sys.argv:
        out = sys.argv[sys.argv.index("--table") + 1]
        with open(out, "w", encoding="utf-8", newline="\n") as handle:
            handle.write("# triage\trule\tkind\tpath\ttext around the match\twritten by\n")
            order = lambda k: (k[3].lower(), k[1])
            for k in sorted(set(old_keys) | set(new_keys), key=order):
                who = "both" if k in both else ("CORVUS only, expected" if k in new_keys else "old tool only")
                text = sorted(texts[new_path][k] or texts[old_path][k])
                shown = ("\t".join(text)).replace("\t", " ")
                if why_expected(k):
                    who = "CORVUS only: " + why_expected(k)
                handle.write("\t".join((k[0], k[1], k[2], k[3], shown, who)) + "\n")
        print("table written:", out)
    return 0 if not unexpected_new and not only_old and not other_text else 1


if __name__ == "__main__":
    sys.exit(main())
