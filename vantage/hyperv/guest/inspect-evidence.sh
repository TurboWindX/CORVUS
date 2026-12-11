#!/bin/bash
# Read-only: find evidence.jsonl in the goad data volume(s) and report any line that is not
# blank yet not valid JSON (the char-0 crash). Uses a locally-present image, no pull.
set -uo pipefail
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -iE 'turbo|runner|goad' | grep -v '<none>' | head -1)
echo "using image: ${IMG:-NONE}"
[ -n "${IMG:-}" ] || { echo "no local image found"; exit 1; }
for v in $(docker volume ls -q | grep -i goad); do
  echo "=== VOL $v ==="
  docker run --rm -i --entrypoint python3 -v "$v":/d "$IMG" - <<'PY'
import glob, json
files = glob.glob("/d/**/evidence.jsonl", recursive=True)
print("files:", files)
for f in files:
    total = bad = blank = 0
    with open(f, "rb") as fh:
        for i, raw in enumerate(fh, 1):
            total = i
            line = raw.decode("utf-8", "replace")
            if not line.strip():
                blank += 1
                print(f"  BLANK line {i}: repr={raw!r}")
                continue
            try:
                json.loads(line)
            except Exception as e:
                bad += 1
                print(f"  BAD line {i}: {e}; repr={raw[:160]!r}")
    print(f"  {f}: {total} lines, {bad} bad, {blank} blank")
PY
done
