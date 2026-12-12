#!/bin/sh
# CORVUS's share classifier against the lab's share server, inside the runner image, with the
# command line the harness builds (tools/snaffle.py), and its result checked line by line against
# the golden file: what the server gave once. The check fails naming each line that differs.
#
#   docker network create th-snaffle-net
#   docker run -d --name th-snaffle-smb --network th-snaffle-net -v "<repo>:/repo:ro" \
#       debian:bookworm-slim sleep infinity
#   docker exec th-snaffle-smb sh /repo/lab/snaffle/samba.sh
#   docker run --rm --network th-snaffle-net --memory 768m -v "<repo>:/repo:ro" -e TARGET=<samba ip> \
#       turboharness-runner sh /repo/lab/snaffle/check.sh
#
# Run 1 is the plan's own command line, with no share named, and two cases of host are checked,
# each against its own part of the golden file:
#   the host lists its shares -- every share walked, the golden file whole. The lab's Samba serves
#   its share list through a worker it starts on demand, and on a single request that worker fails
#   to bind the pipe's socket (samba.sh says what is known); wake-list.py sends twelve requests at
#   once, and once in a while one worker in the burst binds it and serves until it idles out. The
#   check wakes it and runs the case when it takes; when it does not, the check ends with exit 2
#   and says so. This is the case that matters: it is where the lab found the classifier walking
#   nothing on a server that listed its shares with a terminator on each name (2026-12-12,
#   EXPECTED.md).
#   the host refuses to list -- the classifier asks for the well-known names, SYSVOL and ADMIN$
#   answer, and the lines are the golden file's under those two shares. Seen when the server is
#   not awake (the first run of this check usually) and always on one started with `samba.sh nolist`.
# Run 2 names every share on the command line (--shares): the golden file, all of it. Run 3 names
# SYSVOL and a share that is not there. Run 4: a Kerberos login where there is no KDC (ganesha is
# not one, nor is the Samba server). Run 5: the same tree over NFS, against the same golden file,
# when NFSTARGET names the lab's NFS server (lab/snaffle/ganesha.sh); without it the check says so
# and ends with exit 2. Run 6: the files a rule hit are kept (-m, -l 49152, --keep-count 20) and an
# account's name is looked for (--users, --user-min-len 6): the golden file's 31 lines and one more
# (KeepDomainUserNames), 17 files kept and the disk image over the limit, in a third file.
# and ends with exit 2.
TARGET="${TARGET:-127.0.0.1}"
PASSWORD="${PASSWORD:-P@ss-w0rd-7}"
SECRET="$(/opt/impacket/bin/python -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$PASSWORD")"
LIST="scripts,Users,SYSVOL,public,ADMIN\$,print\$,SCCMContentLib\$"
FLAGS="--no-progress -e -w 16 --dl-total 4 --dl-per-machine 2 --maxfile 10485760 --chars-before-match 160 --chars-after-match 160"
URL="smb2+ntlm-password://jdoe:${SECRET}@${TARGET}"
# the classifier as the runner image carries it (the path tools/snaffle.py names), or -- before the
# image has it -- from the mounted repository
if [ -f /app/src/turboharness/shareclass.py ]; then OURS="/opt/impacket/bin/python /app/src/turboharness/shareclass.py"; else OURS="/opt/impacket/bin/python /repo/core/src/turboharness/shareclass.py"; fi
show() { for path in "$1"/Snaffler_*[0-9].tsv; do [ -f "$path" ] && sed 's/\t/<TAB>/g' "$path" | cut -c1-200; done; }
errors() { for path in "$1"/Snaffler_error_*.tsv; do [ -f "$path" ] && sed 's/\t/<TAB>/g' "$path" | cut -c1-330; done; }
count() { cat "$1"/Snaffler_2*[0-9].tsv 2>/dev/null | wc -l | tr -d ' '; }   # (not `wc -l < pattern`: dash leaves that unexpanded here)
# A fresh container each time: nothing of an earlier run may be read as this one's, and nothing
# here removes a directory (the container is --rm, and its /ws goes with it).
if [ -e /ws/list ]; then echo "this container has run the check before: run it in a fresh one"; exit 1; fi
mkdir -p /ws/list /ws/named /ws/one /ws/listed; cd /ws

judge() {
  # judge <golden file part> <directory>: are the directory's result lines exactly that part of
  # the golden file (compare.py, quietly)?
  python /repo/lab/snaffle/compare.py "$1" "$2"/Snaffler_2*[0-9].tsv >/dev/null 2>&1 && return 0
  return 1
}

echo "== 1a. the plan's own command line, on the server as it is: the host's share list, or the well-known names if it refuses"
timeout 120 $OURS $FLAGS -b /ws/dl -o /ws/list "$URL" "$TARGET"; echo "exit $?"
echo "-- result lines:"; show /ws/list
echo "-- the error file:"; errors /ws/list
first=0
unshown=0
if judge /repo/lab/snaffle/golden.tsv /ws/list; then
  echo "-- the host LISTED its shares: every one walked, the golden file whole ($(count /ws/list) lines)"
  echo "cases shown: listed"
else
  awk -F'\t' '$4 ~ /SYSVOL|ADMIN/ {print}' /repo/lab/snaffle/golden.tsv > /ws/known.tsv
  echo "-- the host REFUSED to list its shares: the well-known names were asked for. Against the golden file's lines under SYSVOL and ADMIN\$:"
  python /repo/lab/snaffle/compare.py /ws/known.tsv /ws/list/Snaffler_2*[0-9].tsv || first=1
  grep -q "the share list was refused: tried 27 well-known names; can be read: SYSVOL, ADMIN\$; there but not listable: none; no answer: none" /ws/list/Snaffler_error_*.tsv \
    || { echo "   the error file does not say which well-known names answered"; first=1; }
  echo "== 1b. the same command line once the server serves its share list (wake-list.py)"
  /opt/impacket/bin/python /repo/lab/snaffle/wake-list.py "$TARGET" "$PASSWORD" 2 || {
    echo "   the share list could not be woken: the case of a host that LISTS its shares is NOT SHOWN in this run"; unshown=1; }
  timeout 120 $OURS $FLAGS -b /ws/dl -o /ws/listed "$URL" "$TARGET"; echo "exit $?"
  echo "-- result lines:"; show /ws/listed
  echo "-- the error file:"; errors /ws/listed
  if judge /repo/lab/snaffle/golden.tsv /ws/listed; then
    echo "-- the host LISTED its shares: every one walked, the golden file whole ($(count /ws/listed) lines)"
    echo "cases shown: refused (1a), listed (1b)"
  else
    echo "-- still not the golden file whole ($(count /ws/listed) lines), so the case of a host that LISTS its shares is NOT SHOWN in this run"
    unshown=1
    python /repo/lab/snaffle/compare.py /repo/lab/snaffle/golden.tsv /ws/listed/Snaffler_2*[0-9].tsv | grep -E "MISSING|EXTRA|DIFFERS" | head -5
  fi
fi
echo "exit $first"

echo "== 2. every share named on the command line (--shares)"
timeout 300 $OURS $FLAGS -b /ws/dl -o /ws/named --shares "$LIST" "$URL" "$TARGET"; echo "exit $?"
echo "-- result lines:"; show /ws/named
echo "-- the error file:"; errors /ws/named
echo "-- line endings (lines ending in CR LF):"; od -c /ws/named/Snaffler_2*[0-9].tsv | grep -c '\\r  \\n'
echo "-- files left under -b:"; find /ws/dl -type f | wc -l
echo "-- against the golden file:"
python /repo/lab/snaffle/compare.py /repo/lab/snaffle/golden.tsv /ws/named/Snaffler_2*[0-9].tsv
code=$?
echo "compare exit $code"

echo "== 3. SYSVOL named, and with it a share that is not there"
timeout 120 $OURS $FLAGS -b /ws/dl -o /ws/one --shares "SYSVOL,no-such-share" "$URL" "$TARGET"; echo "exit $?"
echo "-- result lines:"; show /ws/one
echo "-- the error file:"; errors /ws/one
one=0
[ "$(count /ws/one)" = "2" ] || { echo "   two lines were expected: SYSVOL's own and unattend.xml"; one=1; }
awk -F'\t' '$4 ~ /SYSVOL/ {print}' /repo/lab/snaffle/golden.tsv > /ws/sysvol.tsv
python /repo/lab/snaffle/compare.py /ws/sysvol.tsv /ws/one/Snaffler_2*[0-9].tsv || one=1
[ "$(sed 's/\t/<TAB>/g' /ws/one/Snaffler_error_*.tsv | tr -d '\r')" = "ERROR<TAB>${TARGET}<TAB>no-such-share: no such share" ] || { echo "   the error file was expected to hold only: no-such-share: no such share"; one=1; }
echo "exit $one"

echo "== 4. a Kerberos login on a server that is no domain controller (this lab has no KDC)"
# What the lab can show of Kerberos: not a login (there is no KDC to ask) but the road to one, as
# far as impacket goes with each kind of secret, and what the run then says. The server answers
# nothing on port 88; the run must say so, in those words, and write no result line.
mkdir -p /ws/kerb/aes256 /ws/kerb/ccache /ws/kerb/nocache
KEY=cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd
timeout 120 $OURS $FLAGS -b /ws/dl -o /ws/kerb/aes256 --dc "$TARGET" --hostnames "$TARGET=fs01.lab.example" \
  "smb2+kerberos+aes256://LAB\\jdoe:${KEY}@${TARGET}" "$TARGET"; echo "exit $?"
errors /ws/kerb/aes256
kerb=0
[ "$(count /ws/kerb/aes256)" = "0" ] || { echo "   no result line was expected"; kerb=1; }
grep -q "could not log in: the domain controller at ${TARGET} did not answer on port 88" /ws/kerb/aes256/Snaffler_error_*.tsv \
  || { echo "   the error file was expected to say the domain controller did not answer on port 88"; kerb=1; }
# a ticket login, and no ticket: said to be that, and nothing is asked of the controller
timeout 120 $OURS $FLAGS -b /ws/dl -o /ws/kerb/nocache --dc "$TARGET" --hostnames "$TARGET=fs01.lab.example" \
  "smb2+kerberos+ccache://LAB\\jdoe@${TARGET}" "$TARGET"; echo "exit $?"
errors /ws/kerb/nocache
grep -q "could not log in: no ticket: KRB5CCNAME names no file here" /ws/kerb/nocache/Snaffler_error_*.tsv \
  || { echo "   the error file was expected to say there is no ticket"; kerb=1; }
echo "exit $kerb"

echo "== 5. the same tree over NFS, by CORVUS's own NFSv3 client (needs NFSTARGET: lab/snaffle/ganesha.sh)"
#   docker run -d --name th-snaffle-nfs --network th-snaffle-net --cap-add DAC_READ_SEARCH \
#       -v "<repo>:/repo:ro" -v th-snaffle-nfs-srv:/srv debian:bookworm-slim sleep infinity
#   docker exec th-snaffle-nfs sh /repo/lab/snaffle/ganesha.sh
# and NFSTARGET=<its ip> on this check. The NFS server exports the lab's tree under the Samba
# share's names, so the golden file is the same file: every line, with the path written the NFS
# way (host:/export\file, brought to the SMB form by compare.py). No port mapper answers on the
# lab's NFS server (111 closed), which is what a firewall that drops 111 looks like: the client
# goes to the daemons' usual ports.
over=0
if [ -n "${NFSTARGET:-}" ]; then
  mkdir -p /ws/nfs
  timeout 300 $OURS $FLAGS -b /ws/dl -o /ws/nfs "nfs://${NFSTARGET}/?privport=1&uid=0&gid=0" "$NFSTARGET"; echo "exit $?"
  echo "-- result lines:"; show /ws/nfs | cut -c1-170
  echo "-- the error file:"; errors /ws/nfs
  echo "-- against the golden file:"
  python /repo/lab/snaffle/compare.py /repo/lab/snaffle/golden.tsv /ws/nfs/Snaffler_2*[0-9].tsv || over=1
  # one error line, the directory the login cannot list; the pointer to a pruned file is passed over
  [ "$(cat /ws/nfs/Snaffler_error_*.tsv | wc -l | tr -d ' ')" = "1" ] || { echo "   one error line was expected over NFS"; over=1; }
  grep -q "could not list ${NFSTARGET}:/srv/byname/public.locked: NFS error: status 13 (NFS3ERR_ACCES: permission denied)" /ws/nfs/Snaffler_error_*.tsv \
    || { echo "   the error line was expected to be the directory that cannot be listed"; over=1; }
  # the exports named, and one that is not there
  mkdir -p /ws/nfs-one
  timeout 120 $OURS $FLAGS -b /ws/dl -o /ws/nfs-one --shares "/srv/byname/SYSVOL,/no-such-export" "nfs://${NFSTARGET}/?privport=0" "$NFSTARGET"; echo "exit $?"
  [ "$(count /ws/nfs-one)" = "2" ] || { echo "   two lines were expected: SYSVOL's own and unattend.xml"; over=1; }
  python /repo/lab/snaffle/compare.py /ws/sysvol.tsv /ws/nfs-one/Snaffler_2*[0-9].tsv || over=1
  # what "not there" is over NFS is the server's to say: Linux's server answers MNT3ERR_NOENT and
  # nfs-ganesha (the lab's) MNT3ERR_ACCES for a path it does not export -- to the walk both are
  # "not walked", and the line must be the one about that export, and the only one
  [ "$(cat /ws/nfs-one/Snaffler_error_*.tsv | wc -l | tr -d ' ')" = "1" ] || { echo "   one error line was expected"; over=1; }
  sed 's/\t/<TAB>/g' /ws/nfs-one/Snaffler_error_*.tsv | tr -d '\r' \
    | grep "^ERROR<TAB>${NFSTARGET}<TAB>/no-such-export: " \
    | grep -E "no such share|does not export that to this client" >/dev/null \
    || { echo "   the error file was expected to hold only the line about /no-such-export"; over=1; }
  echo "exit $over"
else
  echo "   NOT SHOWN in this run: NFSTARGET was not given (the lab's NFS server, lab/snaffle/ganesha.sh)"
fi

echo "== 6. keeping the files a rule hit (Snaffler's -m), and an account name looked for (its -u)"
# The command line the harness builds when a plan asks to keep files (tools/snaffle.py: -m, -l
# 49152, --keep-count) and names an account (--users, --user-min-len 6). The hit lines are the
# golden file's plus one: the lab's reset.ps1 names CORVUS\svc_web, and svc_web is the account
# looked for (adm is too short). The kept-files file has a row per file a rule hit: 17 kept, all
# but the disk image, which is over 48 KiB and says so. Each kept file is what the server holds:
# the row's digest is checked against the digest of the same file read again over SMB.
mkdir -p /ws/keep/k
printf 'svc_web\nadm\n' > /ws/users.txt
timeout 300 $OURS $FLAGS -b /ws/dl -o /ws/keep --shares "$LIST" -m /ws/keep/k -l 49152 --keep-count 20 \
  --users /ws/users.txt --user-min-len 6 "$URL" "$TARGET"; echo "exit $?"
keep=0
echo "-- the one hit line that is not the golden file's (the account-name rule), and then the rest against it:"
grep "KeepDomainUserNames" /ws/keep/Snaffler_2*[0-9].tsv | sed 's/\t/<TAB>/g' | cut -c1-200
grep -v "KeepDomainUserNames" /ws/keep/Snaffler_2*[0-9].tsv > /ws/keep/the-rest.tsv
python /repo/lab/snaffle/compare.py /repo/lab/snaffle/golden.tsv /ws/keep/the-rest.tsv || keep=1
[ "$(grep -c "KeepDomainUserNames" /ws/keep/Snaffler_2*[0-9].tsv)" = "1" ] || { echo "   one hit line was expected from the account name"; keep=1; }
echo "-- the kept-files file: what became of each file a rule hit"
sed 's/\t/<TAB>/g' /ws/keep/Snaffler_files_*.tsv | cut -c1-170
[ "$(grep -c "^KEPT" /ws/keep/Snaffler_files_*.tsv)" = "17" ] || { echo "   17 files were expected to be kept"; keep=1; }
[ "$(grep -c "^TOO BIG" /ws/keep/Snaffler_files_*.tsv)" = "1" ] || { echo "   one file was expected to be over the limit"; keep=1; }
# (the file's lines end the Windows way, CRLF, as Snaffler's own files do; and dash does not
# expand a pattern in a redirection, so the file goes through cat)
cat /ws/keep/Snaffler_files_*.tsv | tr -d '\r' | awk -F'\t' '$1 == "TOO BIG" && $2 ~ /big\.vmdk$/ && $3 == "10485761" && $4 == "49152" && $5 == "KeepVMDisksByExtension" && $8 == "over the size limit: 10.0MiB, the limit is 48.0KiB" { found = 1 } END { exit !found }' \
  || { echo "   the row over the limit was expected to be the disk image's, with its size and the limit"; keep=1; }
[ "$(find /ws/keep/k -type f | wc -l)" = "17" ] || { echo "   17 files were expected under the keeping directory"; keep=1; }
# a kept file is the server's own: the row's digest, against the digest of the same file read
# again over SMB (impacket, the classifier's own session; the password as the URL carries it)
ROW="$(grep "scripts/web.config" /ws/keep/Snaffler_files_*.tsv)"
KEPT="$(printf '%s' "$ROW" | cut -f6 | tr -d '\r')"
DIGEST="$(printf '%s' "$ROW" | cut -f7 | tr -d '\r')"
AGAIN="$(/opt/impacket/bin/python -c 'import hashlib, sys
from urllib.parse import unquote
from impacket.smbconnection import SMBConnection
login = unquote(sys.argv[2])
conn = SMBConnection(sys.argv[1], sys.argv[1], sess_port=445, timeout=30)
conn.login("jdoe", login, "")
held = bytearray()
conn.getFile("scripts", "web.config", held.extend, shareAccessMode=7)
print(hashlib.sha256(held).hexdigest())' "$TARGET" "$SECRET")"
echo "-- the kept web.config: kept under $KEPT; the row's digest $DIGEST; read again over SMB: $AGAIN"
[ "$DIGEST" = "$AGAIN" ] || { echo "   the kept file's digest was expected to be the server's own"; keep=1; }
echo "exit $keep"

echo "== through the runner's own job (lab/snaffle/plan.py)"
cd /ws && PYTHONPATH=/repo/core/src python /repo/lab/snaffle/plan.py "$TARGET" "$PASSWORD" "${NFSTARGET:-}"
plan=$?
echo "plan exit $plan"
# exit 0: every case shown and every line right. 1: a line differs, is missing or is extra, or a
# job did not end as it should. 2: all of that is right, but a case could not be shown (the Samba
# share list would not wake; the NFS server was not given).
[ "$first" = 0 ] && [ "$code" = 0 ] && [ "$one" = 0 ] && [ "$kerb" = 0 ] && [ "$over" = 0 ] && [ "$keep" = 0 ] && [ "$plan" = 0 ] || exit 1
[ "$unshown" = 0 ] || { echo "== exit 2: right, but the listing case is NOT SHOWN in this run (run it again)"; exit 2; }
[ -n "${NFSTARGET:-}" ] || { echo "== exit 2: right, but NFS is NOT SHOWN in this run (give NFSTARGET)"; exit 2; }
echo "== exit 0: every case shown"
exit 0
