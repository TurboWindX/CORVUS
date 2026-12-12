#!/bin/sh
# The two share classifiers side by side, against the lab's share server, inside the runner image:
# pySnaffler (through lab/snaffle/known_shares.py, the way it was first verified: the shares are
# named, because this Samba answers no share list) and CORVUS's own, with the exact command line the
# harness builds. Then compare.py reads both result files. The rule set pySnaffler embeds predates
# Snaffler's, so a few lines of CORVUS's are expected to be its own: compare.py names them.
#
#   docker network create th-snaffle-net
#   docker run -d --name th-snaffle-smb --network th-snaffle-net --memory 256m \
#       -v "<repo>:/repo:ro" debian:bookworm-slim sleep infinity
#   docker exec th-snaffle-smb sh /repo/lab/snaffle/samba.sh
#   docker run --rm --network th-snaffle-net --memory 768m -v "<repo>:/repo:ro" -e TARGET=<samba ip> \
#       turboharness-runner sh /repo/lab/snaffle/side_by_side.sh
TARGET="${TARGET:-127.0.0.1}"
PASSWORD="${PASSWORD:-P@ss-w0rd-7}"
SECRET="$(/opt/impacket/bin/python -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$PASSWORD")"
SHARES="scripts Users SYSVOL public ADMIN\$ print\$"
LIST="scripts,Users,SYSVOL,public,ADMIN\$,print\$"
rm -rf /ws; mkdir -p /ws/old /ws/new; cd /ws
echo "== pySnaffler"
timeout 300 /opt/pysnaffler/bin/python /repo/lab/snaffle/known_shares.py "$TARGET" jdoe "$PASSWORD" \
    /ws/old/Snaffler_known_shares.tsv $SHARES 2>&1 | grep -v "^Downloading\|^Processing\|^Enumerating" | tail -3
GOLDEN="${GOLDEN:-/ws/golden.tsv}"
# the classifier as the runner image carries it (the path tools/snaffle.py names), or -- before the
# image has it -- from the mounted repository
if [ -f /app/src/turboharness/shareclass.py ]; then OURS="/opt/impacket/bin/python /app/src/turboharness/shareclass.py"; else OURS="/opt/impacket/bin/python /repo/core/src/turboharness/shareclass.py"; fi
echo "== CORVUS's share classifier"
timeout 300 $OURS --no-progress -e -w 16 \
    --dl-total 4 --dl-per-machine 2 --maxfile 10485760 --chars-before-match 160 --chars-after-match 160 \
    -b /ws/dl -o /ws/new --shares "$LIST" "smb2+ntlm-password://jdoe:${SECRET}@${TARGET}" "$TARGET" 2>&1 | tail -2
echo "== compare"
python /repo/lab/snaffle/compare.py /ws/old/Snaffler_known_shares.tsv /ws/new/Snaffler_2*.tsv --table "$GOLDEN"
echo "compare exit $?"; echo "== the golden table"; cat "$GOLDEN" | cut -c1-260
echo "== error files"
for path in /ws/new/Snaffler_error_*.tsv; do sed 's/\t/<TAB>/g' "$path" | cut -c1-220; done
