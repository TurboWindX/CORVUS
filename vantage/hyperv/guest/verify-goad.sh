#!/bin/bash
set -uo pipefail
echo "HEALTH:"
curl -fsS -m 5 http://127.0.0.1:8787/api/health || echo "(health failed)"
echo
echo "---HEAL WARNING (expect a 'crash fragment' line)---"
cd /opt/turboharness
docker compose -p th-goad logs core 2>&1 | grep -iE "crash fragment|dropped|Traceback|EvidenceError" | tail -5 || echo "(none)"
echo "---EVIDENCE LINE COUNT (expect 157, NUL line gone)---"
docker run --rm -v th-goad_th-data:/d alpine wc -l /d/goad-ludus/evidence.jsonl
