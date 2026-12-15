#!/bin/bash
set -euo pipefail
rm -rf /opt/turboharness.new && mkdir -p /opt/turboharness.new
tar -xzf /mnt/c/th/harness.tgz -C /opt/turboharness.new
if [ -d /opt/turboharness ]; then rm -rf /opt/turboharness.old; mv /opt/turboharness /opt/turboharness.old; fi
mv /opt/turboharness.new /opt/turboharness
cd /opt/turboharness
[ "${1:-}" = "--unpack-only" ] && { echo "unpacked, not started"; exit 0; }
echo "--- build and start (lab profile) ---"
# the add-on lets core show what the host reported of the fence on this VM's uplink
FILES="-f compose.yaml -f vantage/hyperv/guest/compose.vantage.yaml"
docker compose $FILES --profile lab up --build -d > /tmp/th-up.log 2>&1 || { tail -40 /tmp/th-up.log; exit 1; }
tail -8 /tmp/th-up.log
echo "--- state ---"
docker compose $FILES --profile lab ps --format 'table {{.Service}}\t{{.State}}\t{{.Status}}'
for i in $(seq 1 30); do curl -fsS -m 3 http://127.0.0.1:8787/api/health && break || sleep 2; done; echo
curl -fsS -m 5 http://127.0.0.1:8787/api/network | python3 -c "import json,sys; d=json.load(sys.stdin); print('egress:', {k: d['vantage'].get('egress', {}).get(k) for k in ('locked','interface','addresses','problem')})"
df -h / | tail -1
