#!/bin/sh
# CORVUS's share classifier against the lab's share server, inside the runner image, with the
# command line the harness builds (tools/snaffle.py), and its result checked line by line against
# the golden file: what the server gave once. The check fails naming each line that differs.
#
#   docker network create th-snaffle-net
#   docker run -d --name th-snaffle-smb --network th-snaffle-net --memory 256m \
#       -v "<repo>:/repo:ro" debian:bookworm-slim sleep infinity
#   docker exec th-snaffle-smb sh /repo/lab/snaffle/samba.sh
#   docker run --rm --network th-snaffle-net --memory 768m -v "<repo>:/repo:ro" -e TARGET=<samba ip> \
#       turboharness-runner sh /repo/lab/snaffle/check.sh
#
# The shares are named (--shares): this Samba answers no share list under Docker Desktop. The
# first run asks for it all the same and shows what the tool says of a host that will not tell.
TARGET="${TARGET:-127.0.0.1}"
PASSWORD="${PASSWORD:-P@ss-w0rd-7}"
SECRET="$(/opt/impacket/bin/python -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$PASSWORD")"
LIST="scripts,Users,SYSVOL,public,ADMIN\$,print\$"
FLAGS="--no-progress -e -w 16 --dl-total 4 --dl-per-machine 2 --maxfile 10485760 --chars-before-match 160 --chars-after-match 160"
# the classifier as the runner image carries it (the path tools/snaffle.py names), or -- before the
# image has it -- from the mounted repository
if [ -f /app/src/turboharness/shareclass.py ]; then OURS="/opt/impacket/bin/python /app/src/turboharness/shareclass.py"; else OURS="/opt/impacket/bin/python /repo/core/src/turboharness/shareclass.py"; fi
rm -rf /ws; mkdir -p /ws/list /ws/named; cd /ws
echo "== the host's own share list (NetShareEnum over srvsvc): what this Samba answers here"
timeout 120 $OURS $FLAGS -b /ws/dl -o /ws/list "smb2+ntlm-password://jdoe:${SECRET}@${TARGET}" "$TARGET"; echo "exit $?"
for path in /ws/list/Snaffler_error_*.tsv; do sed 's/\t/<TAB>/g' "$path" | cut -c1-200; done
echo "== the shares named on the command line"
timeout 300 $OURS $FLAGS -b /ws/dl -o /ws/named --shares "$LIST" "smb2+ntlm-password://jdoe:${SECRET}@${TARGET}" "$TARGET"; echo "exit $?"
echo "== the error file"
for path in /ws/named/Snaffler_error_*.tsv; do sed 's/\t/<TAB>/g' "$path" | cut -c1-200; done
echo "-- line endings (lines ending in CR LF):"; od -c /ws/named/Snaffler_2*.tsv | grep -c '\\r  \\n'
echo "-- files left under -b:"; find /ws/dl -type f | wc -l
echo "== against the golden file"
python /repo/lab/snaffle/compare.py /repo/lab/snaffle/golden.tsv /ws/named/Snaffler_2*.tsv
code=$?
echo "compare exit $code"
echo "== through the runner's own job (lab/snaffle/plan.py)"
cd /ws && PYTHONPATH=/repo/core/src python /repo/lab/snaffle/plan.py "$TARGET" "$PASSWORD"
plan=$?
echo "plan exit $plan"
[ "$code" = 0 ] && [ "$plan" = 0 ]
