r"""Check the share classifier's result file against the golden file of the lab's share server.

    python compare.py lab/snaffle/golden.tsv <CORVUS's tsv>            # check: exit 0 when the same
    python compare.py lab/snaffle/golden.tsv <CORVUS's tsv> --add-new # put rows the golden file lacks at its end

A line is compared as (triage, rule, kind, path) and the text around the match. The time, the size
and the last-write time are left out: the time is the moment the tool looked, and the others are
the server's. The path is compared without its host part (the lab's address changes with the
network the container is given); a line of the SCCM content library names the host twice, in the
file's own path and in the name it was classified as, and both are left out.

Over NFS the path is written the NFS way (host:/the/export\file) where over SMB it is
\\host\share\file, and the export's path is longer than the share's name (/srv/byname/Users against
Users): it is brought to the SMB form too, by the export's last component, so that one golden file
holds both protocols and each can be seen to give the same lines.

The golden file, lab/snaffle/golden.tsv, is what the lab server gave once, line by line: lines
beginning with # say when and how. Its last column says who wrote each line on that day -- "both"
when the tool CORVUS's classifier replaced wrote the same line (it was pySnaffler, which is no
longer in the image), or why it did not. It is history, and it is not compared.

The check fails, naming each line, when the classifier writes a line the golden file does not
have, does not write one it has, or writes different text around a match. --add-new is for a file
newly put on the lab server (lab/snaffle/EXPECTED.md says to): it appends the lines the golden
file has no path for, and never drops or changes a line that is there.
"""

from __future__ import annotations

import collections
import datetime
import re
import sys

HOST = re.compile(r"\\\\[^\\]+\\")     # every "\\host\": a line of the SCCM walk carries two
NFS_HOST = re.compile(r"(^|#_as_#)([^\\\t:]+):/[^\\\t\\]*")     # host:/export, at the front or after #_as_#


def without_host(path: str) -> str:
    """A path without the parts that differ from one run or one protocol to the next."""
    if not path.startswith("\\\\"):
        # over NFS: the export's path goes, its last component stays (the share's name over SMB),
        # and what is written is the SMB form: \\<host>\\<name>
        path = NFS_HOST.sub(lambda m: m.group(1) + "\\\\<host>\\" + m.group(0).rsplit("/", 1)[-1], path)
    return HOST.sub(r"\\<host>\\", path)


def key(parts: list[str]) -> tuple:
    return parts[2], parts[3], parts[1], without_host(parts[8])


def read_results(path: str) -> dict[tuple, str]:
    """The classifier's result file: key -> the text around the match, as one line."""
    rows: dict[tuple, str] = {}
    with open(path, encoding="utf-8", errors="replace", newline="") as handle:
        for raw in handle:
            parts = raw.rstrip("\r\n").split("\t")
            if len(parts) < 10 or parts[0] == "ERROR" or parts[4] != "R":
                continue
            rows[key(parts)] = "\t".join(parts[9:]).replace("\t", " ")
    return rows


def read_golden(path: str) -> tuple[list[str], dict[tuple, str]]:
    header: list[str] = []
    rows: dict[tuple, str] = {}
    with open(path, encoding="utf-8", newline="") as handle:
        for raw in handle:
            raw = raw.rstrip("\r\n")
            if raw.startswith("#"):
                header.append(raw)
                continue
            parts = raw.split("\t")
            if len(parts) < 5 or parts[0] == "triage":
                continue
            rows[(parts[0], parts[1], parts[2], without_host(parts[3]))] = parts[4]
    return header, rows


def show(k: tuple) -> str:
    return "%s %s %s %s" % (k[0], k[1], k[2], k[3])


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) != 2:
        print(__doc__.strip().splitlines()[0])
        print("    python compare.py <golden.tsv> <CORVUS's tsv> [--add-new]")
        return 2
    golden_path, result_path = args
    header, golden = read_golden(golden_path)
    written = read_results(result_path)
    missing = sorted(set(golden) - set(written))
    extra = sorted(set(written) - set(golden))
    changed = sorted(k for k in set(golden) & set(written) if golden[k] != written[k])
    print("golden file: %d lines | written now: %d lines | the same (triage, rule, kind, path, text): %d" % (
        len(golden), len(written), len(set(golden) & set(written)) - len(changed)))
    for k in missing:
        print("   MISSING, in the golden file and not written now:", show(k))
    for k in changed:
        print("   TEXT DIFFERS:", show(k), "| golden:", golden[k][:90], "| now:", written[k][:90])
    if "--add-new" in sys.argv:
        if extra and not missing and not changed:
            with open(golden_path, "a", encoding="utf-8", newline="\n") as handle:
                for k in extra:
                    handle.write("\t".join((k[0], k[1], k[2], k[3], written[k],
                                            "added " + datetime.date.today().isoformat())) + "\n")
            print("added to the golden file:", len(extra))
            return 0
        print("--add-new only adds lines the golden file has no path for: a missing or changed line is not added")
        return 1
    for k in extra:
        print("   EXTRA, written now and not in the golden file:", show(k), "|", written[k][:90])
    return 0 if not (missing or extra or changed) else 1


if __name__ == "__main__":
    sys.exit(main())
