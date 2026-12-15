#!/bin/bash
# usage: 6-engagement-up.sh <name>
# Starts the harness for the engagement in /opt/th-engagements/<name> (kept outside the
# source tree, so an update of the source does not touch it), with the VPN add-on.
# Each engagement is its own compose project: its containers and its data volume are
# its own. Only one runs at a time: they share the control network and the GUI port.
set -euo pipefail
NAME="${1:-}"
[[ "$NAME" =~ ^[a-z0-9][a-z0-9-]{0,30}$ ]] || { echo "usage: $0 <name>  (lower-case letters, digits, '-')"; exit 2; }
DIR="/opt/th-engagements/$NAME"
[ -f "$DIR/scope.yaml" ] || { echo "no $DIR/scope.yaml"; exit 2; }
cd /opt/turboharness
for project in $(docker compose ls -q); do
  [ "$project" = "th-$NAME" ] || { echo "--- stopping $project ---"; docker compose -p "$project" down 2>&1 | tail -3; }
done
echo "--- build and start th-$NAME ---"
export TH_ENGAGEMENT="$DIR"
# compose.vantage.yaml: core shows what the host reported of the fence on this VM's uplink
docker compose -p "th-$NAME" -f compose.yaml -f compose.vpn.yaml -f vantage/hyperv/guest/compose.vantage.yaml up --build -d > /tmp/th-up.log 2>&1 || { tail -40 /tmp/th-up.log; exit 1; }
tail -6 /tmp/th-up.log
for i in $(seq 1 30); do curl -fsS -m 3 http://127.0.0.1:8787/api/health > /dev/null && break || sleep 2; done
docker compose -p "th-$NAME" ps --format 'table {{.Service}}\t{{.State}}\t{{.Status}}'
