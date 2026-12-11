#!/bin/bash
# Repair a crash-truncated evidence.jsonl: drop a TRAILING all-NUL fragment left by an unclean
# shutdown, keep every real record, verify the hash chain still links. Backs up first; aborts
# unless the only non-JSON line is pure NUL and nothing valid follows it. Read-write on the volume.
set -uo pipefail
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -iE 'turbo|runner|goad' | grep -v '<none>' | head -1)
[ -n "${IMG:-}" ] || { echo "no local image"; exit 1; }
for v in $(docker volume ls -q | grep -i goad); do
  docker run --rm -i --entrypoint python3 -v "$v":/d "$IMG" - <<'PY'
import glob, json, os, time
for f in glob.glob("/d/**/evidence.jsonl", recursive=True):
    with open(f, "rb") as fh:
        raw_lines = fh.readlines()
    kept, dropped = [], []
    for i, raw in enumerate(raw_lines, 1):
        s = raw.decode("utf-8", "replace")
        if not s.strip():
            dropped.append((i, "blank", raw)); continue
        try:
            json.loads(s); kept.append((i, raw))
        except Exception as e:
            dropped.append((i, str(e), raw))
    if not dropped:
        print(f"{f}: clean, nothing to do"); continue
    # safety: every dropped line must be trailing (after the last kept line) and NUL/whitespace only
    last_kept = kept[-1][0] if kept else 0
    bad = []
    for i, why, raw in dropped:
        if i <= last_kept:
            bad.append(f"line {i} not trailing ({why})")
        if raw.strip(b"\x00\r\n\t "):
            bad.append(f"line {i} has non-NUL content: {raw[:80]!r}")
    if bad:
        print(f"{f}: ABORT, unsafe:\n  " + "\n  ".join(bad)); continue
    # verify the kept records form a linked chain by their stored prev/hash
    prev = None
    recs = [json.loads(r.decode('utf-8')) for _, r in kept]
    chain_ok = True
    for n, rec in enumerate(recs):
        if n == 0:
            prev = rec.get("hash")
        else:
            if rec.get("prev") != recs[n-1].get("hash"):
                chain_ok = False; print(f"  chain break at seq {rec.get('seq')}")
            prev = rec.get("hash")
    bak = f"{f}.corrupt-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.bak"
    os.rename(f, bak)  # keep the original byte-for-byte
    tmp = f + ".tmp"
    with open(tmp, "wb") as out:
        for _, r in kept:
            if not r.endswith(b"\n"): r += b"\n"
            out.write(r)
    os.replace(tmp, f)
    print(f"{f}: kept {len(kept)} records, dropped {len(dropped)} trailing NUL line(s), "
          f"chain_ok={chain_ok}, backup={bak}")
PY
done
