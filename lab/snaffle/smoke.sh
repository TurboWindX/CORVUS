#!/bin/sh
# NOTE (2026-12-12): the snaffle plan no longer runs pysnaffler; it runs CORVUS's own share
# classifier (core/src/turboharness/shareclass.py). The proof of that one, side by side with this
# tool on the same server, is lab/snaffle/side_by_side.sh; what the server should give is
# lab/snaffle/EXPECTED.md. This script stays as it was written, for the tool it was written for.
#
# pysnaffler against a real share server, inside the runner image, with the exact command line the
# harness builds. It checks what tools/snaffle.py assumes: the connection URL logs in, the result
# file lands where -o says and is named as the parser expects, and its lines read as it reads them
# (nine tab-separated columns, then the text around the match).
#
# The server is Samba (impacket's smbserver.py will not do: it has no srvsvc pipe, so aiosmb's share
# enumeration is refused there). One way to stand it up:
#
#   docker network create th-snaffle-net
#   docker run -d --name th-snaffle-samba --network th-snaffle-net \
#       -e "ACCOUNT_jdoe=P@ss-w0rd-7" -e "SAMBA_CONF_writable=yes" -e "WSDD=0" \
#       -v th-snaffle-storage:/storage ghcr.io/servercontainers/samba:smbd-only-latest
#   # then a directory per share under /storage, owned by jdoe, with files like the ones below
#
#   docker build -f core/Dockerfile --target runner -t th-snaffle-smoke .
#   docker run --rm --network th-snaffle-net -v "<repo>:/repo:ro" -e TARGET=<samba ip> \
#       th-snaffle-smoke sh /repo/lab/snaffle/smoke.sh
set -e
TARGET="${TARGET:-127.0.0.1}"
PASSWORD="${PASSWORD:-P@ss-w0rd-7}"
mkdir -p /ws/out /ws/dl
cd /ws
PYTHONPATH=/repo/core/src python - "$TARGET" "$PASSWORD" <<'PY'
import subprocess
import sys
from pathlib import Path
from turboharness.tools import snaffle

target, password = sys.argv[1], sys.argv[2]
req = snaffle.SnaffleRequest(hosts=[target], username="jdoe", password=password)
argv = snaffle.build_argv(req, out_dir="/ws/out", base="/ws/dl")
print("COMMAND:", snaffle.render_command(req))
done = subprocess.run(argv, cwd="/ws", capture_output=True, text=True, timeout=600)
print("EXIT:", done.returncode)
print("STDOUT:", done.stdout.strip()[-300:])
print("STDERR:", done.stderr.strip()[-400:])
for path in sorted(Path("/ws/out").iterdir()):
    print("FILE:", path.name)
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[:25]:
        print("   ", line.replace("\t", "<TAB>")[:330])
print("DOWNLOADED LEFT:", [str(p) for p in Path("/ws/dl").rglob("*") if p.is_file()])
# ... and then everything of the tool but the enumeration of the shares (see known_shares.py),
# written with the same name the tool gives its results
subprocess.run(["/opt/pysnaffler/bin/python", "/repo/lab/snaffle/known_shares.py", target, "jdoe", password,
                "/ws/out/Snaffler_known_shares.tsv", "scripts", "Users", "SYSVOL", "public"], cwd="/ws", timeout=600)
for line in Path("/ws/out/Snaffler_known_shares.tsv").read_text(encoding="utf-8", errors="replace").splitlines()[:25]:
    print("   ", line.replace("\t", "<TAB>")[:330])
print("PARSED (known shares):")
lines, errors = snaffle.read_results(Path("/ws/out"))
found = snaffle.collect(lines, hosts={target.lower()}, min_triage="yellow", max_hits=300)
print("PARSED:", found["counts"], "kept", len(found["hits"]), "errors", errors[:2])
for hit, record in zip(found["hits"], found["records"]):
    print("   ", hit["triage"], "|", hit["rule"], "|", hit["share"], hit["path"], "|", record["value"][:110],
          "| manual_pull" if hit["manual_pull"] else "")
PY
