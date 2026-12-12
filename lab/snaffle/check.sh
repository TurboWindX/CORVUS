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
# and ends with exit 2. Run 6: the files a rule hit are kept (-m, --keep-count 20; no size limit)
# and an account's name is looked for (--users, --user-min-len 6): the golden file's 31 lines and
# one more (KeepDomainUserNames), 18 files kept, the disk image among them, in a third file. Run 7: a
# dry run (--dry-run: no file opened, 13 lines, each one of the golden file's but for the content
# library's own) and a listing (--filelist: 44 rows, a fourth file), with --timeout on the command line.
# Run 8: an operator's own rule files, laid over Snaffler's set (--add-rules: 27 lines) and replacing
# it (--rules: 8 lines). Run 9, when BIGTARGET names the lab's big-file server (samba.sh big):
# the pull plan's own script pulls a file of 3 GiB over SMB and over NFS into a hold.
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
# The command line the harness builds when a plan asks to keep files (tools/snaffle.py: -m and
# --keep-count, and no -l: a kept file has no size limit) and names an account (--users,
# --user-min-len 6). The hit lines are the golden file's plus one: the lab's reset.ps1 names
# CORP\svc_web, and svc_web is the account looked for (adm is too short). The kept-files file has
# a row per file a rule hit: 18 kept, the disk image among them (10 MB and one byte: over
# Snaffler's own -l, kept here). Each kept file is what the server holds: the row's digest is
# checked against the digest of the same file read again over SMB, streamed and hashed as it comes.
# (Until 2026-12-12 a kept file was capped at 48 KiB and the disk image was a TOO BIG row: a kept
# file rode home inside the job's result then. It goes into the job's hold now, any size.)
mkdir -p /ws/keep/k
printf 'svc_web\nadm\n' > /ws/users.txt
timeout 300 $OURS $FLAGS -b /ws/dl -o /ws/keep --shares "$LIST" -m /ws/keep/k --keep-count 20 \
  --users /ws/users.txt --user-min-len 6 "$URL" "$TARGET"; echo "exit $?"
keep=0
echo "-- the one hit line that is not the golden file's (the account-name rule), and then the rest against it:"
grep "KeepDomainUserNames" /ws/keep/Snaffler_2*[0-9].tsv | sed 's/\t/<TAB>/g' | cut -c1-200
grep -v "KeepDomainUserNames" /ws/keep/Snaffler_2*[0-9].tsv > /ws/keep/the-rest.tsv
python /repo/lab/snaffle/compare.py /repo/lab/snaffle/golden.tsv /ws/keep/the-rest.tsv || keep=1
[ "$(grep -c "KeepDomainUserNames" /ws/keep/Snaffler_2*[0-9].tsv)" = "1" ] || { echo "   one hit line was expected from the account name"; keep=1; }
echo "-- the kept-files file: what became of each file a rule hit"
sed 's/\t/<TAB>/g' /ws/keep/Snaffler_files_*.tsv | cut -c1-170
[ "$(grep -c "^KEPT" /ws/keep/Snaffler_files_*.tsv)" = "18" ] || { echo "   18 files were expected to be kept"; keep=1; }
[ "$(cat /ws/keep/Snaffler_files_*.tsv | wc -l | tr -d ' ')" = "18" ] || { echo "   18 rows were expected, and every one kept"; keep=1; }
[ "$(find /ws/keep/k -type f | wc -l)" = "18" ] || { echo "   18 files were expected under the keeping directory"; keep=1; }
[ "$(find /ws/keep/k -type f -name '*.part' | wc -l)" = "0" ] || { echo "   nothing was expected left beside a kept file"; keep=1; }
[ "$(stat -c %s /ws/keep/k/$TARGET/public/big.vmdk)" = "10485761" ] || { echo "   the disk image was expected kept whole"; keep=1; }
# a kept file is the server's own: the row's digest, against the digest of the same file read
# again over SMB (impacket, the classifier's own session; the password as the URL carries it),
# streamed and hashed as it comes so that a file of any size can be checked so
again() {
/opt/impacket/bin/python -c 'import hashlib, sys
from urllib.parse import unquote
from impacket.smbconnection import SMBConnection
login = unquote(sys.argv[2])
conn = SMBConnection(sys.argv[1], sys.argv[1], sess_port=445, timeout=30)
conn.login("jdoe", login, "")
digest = hashlib.sha256()
conn.getFile(sys.argv[3], sys.argv[4], digest.update, shareAccessMode=7)
print(digest.hexdigest())' "$TARGET" "$SECRET" "$1" "$2"
}
ROW="$(cat /ws/keep/Snaffler_files_*.tsv | tr -d '\r' | grep 'scripts.web.config')"
KEPT="$(printf '%s' "$ROW" | cut -f6)"
DIGEST="$(printf '%s' "$ROW" | cut -f7)"
AGAIN="$(again scripts web.config)"
echo "-- the kept web.config: kept under $KEPT; the row's digest $DIGEST; read again over SMB: $AGAIN"
[ "$DIGEST" = "$AGAIN" ] || { echo "   the kept file's digest was expected to be the server's own"; keep=1; }
ROW="$(cat /ws/keep/Snaffler_files_*.tsv | tr -d '\r' | grep 'public.big.vmdk')"
DIGEST="$(printf '%s' "$ROW" | cut -f7)"
AGAIN="$(again public big.vmdk)"
echo "-- the kept disk image (10485761 bytes): the row's digest $DIGEST; read again over SMB: $AGAIN"
[ "$DIGEST" = "$AGAIN" ] && [ -n "$DIGEST" ] || { echo "   the kept disk image's digest was expected to be the server's own"; keep=1; }
echo "exit $keep"

echo "== 7. a dry run and a listing (--dry-run, --filelist, --timeout): no file is opened"
# The command line the harness builds when a plan asks for a dry run and a listing (--dry-run,
# --filelist) with the connection wait named (--timeout 20). Nothing is opened: every line is one a
# name, an extension or a path gives, and each is one of the golden file's -- but for the content
# library's, which a dry run walks like any directory (its pointers are read in none). The fourth
# file lists every share, folder and file the walk saw, hit or not. And a dry run with -m is refused
# at the command line, before anything is asked of the host.
mkdir -p /ws/dry
SAID="$(timeout 300 $OURS $FLAGS --timeout 20 --dry-run --filelist -b /ws/dl -o /ws/dry --shares "$LIST" "$URL" "$TARGET")"
echo "exit $? | $SAID"
dry=0
[ "$SAID" = "Dry run: no file was opened. Files listed: 27. Hit by name or extension: 5. Would have been read for a rule: 19" ] \
  || { echo "   the dry run's last line was expected to count 27 files listed, 5 hit by name, 19 to be read"; dry=1; }
echo "-- the lines, by kind, triage and rule:"
cut -f2,3,4 /ws/dry/Snaffler_2*[0-9].tsv | sort | uniq -c
[ "$(cat /ws/dry/Snaffler_2*[0-9].tsv | wc -l | tr -d ' ')" = "13" ] || { echo "   13 lines were expected from a dry run"; dry=1; }
[ "$(grep -c "ReadableShare" /ws/dry/Snaffler_2*[0-9].tsv)" = "6" ] || { echo "   six share lines were expected"; dry=1; }
[ "$(grep -c "KeepPassMgrsByExtension" /ws/dry/Snaffler_2*[0-9].tsv)" = "4" ] || { echo "   four keystore lines were expected by extension"; dry=1; }
[ "$(grep -c "KeepVMDisksByExtension" /ws/dry/Snaffler_2*[0-9].tsv)" = "1" ] || { echo "   the disk image's line was expected by extension"; dry=1; }
grep -E "KeepCmdCredentials|KeepPassOrKeyInCode|KeepDbConnStringPw|RelayCertByExtension|#_as_#" /ws/dry/Snaffler_2*[0-9].tsv >/dev/null \
  && { echo "   no line that needs a file's bytes was expected from a dry run"; dry=1; }
# every line but the content library's own is one of the golden file's: compare.py's own key
# (triage, rule, kind, path without the host), the text left out: a dry run has none to show
cat > /ws/dry/within.py <<'PY'
import sys
sys.path.insert(0, "/repo/lab/snaffle")
import compare
_, golden = compare.read_golden("/repo/lab/snaffle/golden.tsv")
dry = compare.read_results(sys.argv[1])
library = [k for k in dry if "FileLib" in k[3]]       # the library's stored files: reached by pointers in a full run
outside = set(dry) - set(library)
extra = sorted(outside - set(golden))
for k in extra:
    print("   a dry run's line that is not the golden file's:", compare.show(k))
print("   of the dry run's %d lines, %d are the golden file's and %d is the content library's own" % (
    len(dry), len(outside), len(library)))
sys.exit(1 if extra or len(library) != 1 else 0)
PY
python /ws/dry/within.py /ws/dry/Snaffler_2*[0-9].tsv || { echo "   every line of a dry run but the library's one was expected to be the golden file's"; dry=1; }
echo "-- the listing, by kind:"
cat /ws/dry/Snaffler_filelist_*.tsv | cut -f1 | sort | uniq -c
[ "$(cat /ws/dry/Snaffler_filelist_*.tsv | wc -l | tr -d ' ')" = "44" ] || { echo "   44 rows were expected in the listing"; dry=1; }
[ "$(cat /ws/dry/Snaffler_filelist_*.tsv | cut -f1 | sort | uniq -c | tr '\n' ' ' | tr -s ' ')" = " 11 Dir 27 File 6 Share " ] \
  || { echo "   6 shares, 11 folders and 27 files were expected in the listing"; dry=1; }
sed 's/\t/<TAB>/g' /ws/dry/Snaffler_filelist_*.tsv | cut -c1-150
# rows as they should be: a file with its size and time, the empty file, a folder the rules keep the
# walk out of (listed all the same), the folder it cannot list, the library's pointers and its stored file
cat /ws/dry/Snaffler_filelist_*.tsv | tr -d '\r' | awk -F'\t' '
  $1 == "File" && $2 == "\\\\" HOST "\\scripts\\web.config" && $3 == "63" && $4 ~ /^20[0-9][0-9]-/ { a = 1 }
  $1 == "File" && $2 == "\\\\" HOST "\\public\\empty.kdbx" && $3 == "0" { b = 1 }
  $1 == "File" && $2 == "\\\\" HOST "\\public\\big.vmdk" && $3 == "10485761" { c = 1 }
  $1 == "Dir" && $2 == "\\\\" HOST "\\public\\Windows" && $3 == "" && $4 == "" { d = 1 }
  $1 == "Dir" && $2 == "\\\\" HOST "\\public\\locked" { e = 1 }
  $1 == "File" && $2 == "\\\\" HOST "\\SCCMContentLib$\\DataLib\\LabApp\\Deploy.ps1.INI" { f = 1 }
  $1 == "File" && $2 == "\\\\" HOST "\\SCCMContentLib$\\FileLib\\ABCD\\ABCDEF0123456789ABCDEF0123456789ABCDEF01" { g = 1 }
  END { exit !(a && b && c && d && e && f && g) }' HOST="$TARGET" \
  || { echo "   rows were expected for web.config, the empty keystore, the disk image, a folder not entered, the folder not listable, a pointer and a stored file"; dry=1; }
cat /ws/dry/Snaffler_filelist_*.tsv | od -c | grep -q '\\r  \\n' || { echo "   the listing's lines were expected to end CRLF"; dry=1; }
[ "$(find /ws/dry -name 'Snaffler_files_*.tsv' | wc -l | tr -d ' ')" = "0" ] || { echo "   no kept-files file was expected from a dry run"; dry=1; }
[ "$(cat /ws/dry/Snaffler_error_*.tsv | wc -l | tr -d ' ')" = "1" ] && grep -q "could not list .*public.locked" /ws/dry/Snaffler_error_*.tsv \
  || { echo "   one error line was expected, about the folder that cannot be listed (and none about a file)"; dry=1; }
echo "-- refused at the command line: a dry run with -m"
$OURS --dry-run -m /ws/dry/k "$URL" "$TARGET" 2>/ws/dry/refused; refused=$?
echo "exit $refused"
[ "$refused" = "2" ] || { echo "   exit 2 was expected from the refusal"; dry=1; }
grep -q "dry-run opens no file, so it can keep none (-m)" /ws/dry/refused || { echo "   the refusal was expected to say a dry run opens no file"; dry=1; }
[ -d /ws/dry/k ] && { echo "   no keeping directory was expected"; dry=1; }
echo "exit $dry"

echo "== 8. the operator's own rule files: laid over Snaffler's set (--add-rules), and replacing it (--rules)"
# What the plan hands the classifier when an operator gives rule files (rule_files): a directory in
# the job's workspace. Two rules of the operator's own: report a readme by its name (Yellow), and
# do not enter a folder called certs. Laid over Snaffler's set: the golden file's 31 lines less
# the five under public\certs, and the readme's. Replacing it: the seven shares' own lines (print$
# is walked then too: nothing discards it) and the readme's, and nothing else.
mkdir -p /ws/rules-add /ws/rules-only /ws/r-add /ws/r-only
cat > /ws/rules-add/operator.toml <<'EOF'
[[ClassifierRules]]
EnumerationScope = "FileEnumeration"
RuleName = "KeepReadmeByFileName"
MatchAction = "Snaffle"
Description = "an operator's rule, for the lab: a readme is worth a look"
MatchLocation = "FileName"
WordListType = "Exact"
WordList = ["readme.txt"]
Triage = "Yellow"

[[ClassifierRules]]
EnumerationScope = "DirectoryEnumeration"
RuleName = "DiscardCertsFolder"
MatchAction = "Discard"
Description = "an operator's rule, for the lab: do not enter a folder called certs"
MatchLocation = "FilePath"
WordListType = "Contains"
WordList = ["certs"]
EOF
cat /ws/rules-add/operator.toml > /ws/rules-only/operator.toml
timeout 300 $OURS $FLAGS -b /ws/dl -o /ws/r-add --shares "$LIST" --add-rules /ws/rules-add "$URL" "$TARGET"; echo "exit $? (laid over)"
timeout 300 $OURS $FLAGS -b /ws/dl -o /ws/r-only --shares "$LIST" --rules /ws/rules-only "$URL" "$TARGET"; echo "exit $? (replacing)"
rules=0
echo "-- laid over Snaffler's set, against the golden file:"
python /repo/lab/snaffle/compare.py /repo/lab/snaffle/golden.tsv /ws/r-add/Snaffler_2*[0-9].tsv | cut -c1-190
echo "-- replacing it: the lines, by kind, triage and rule:"
cut -f2,3,4 /ws/r-only/Snaffler_2*[0-9].tsv | sort | uniq -c
echo "   error lines with Snaffler's rules discarded along: $(cat /ws/r-only/Snaffler_error_*.tsv | wc -l | tr -d ' ')"
cat > /ws/rules-add/expected.py <<'PY'
import sys
sys.path.insert(0, "/repo/lab/snaffle")
import compare
_, golden = compare.read_golden("/repo/lab/snaffle/golden.tsv")
written = compare.read_results(sys.argv[2])
readme = ("Yellow", "KeepReadmeByFileName", "[File]", r"\<host>\public\readme.txt")   # as compare.py writes a path without its host
if sys.argv[1] == "add":
    missing = sorted(set(golden) - set(written))
    extra = sorted(set(written) - set(golden))
    changed = sorted(k for k in set(golden) & set(written) if golden[k] != written[k])
    good = (len(missing) == 5 and all(k[1] == "RelayCertByExtension" and "certs" in k[3] for k in missing)
            and extra == [readme] and not changed)
    print("   golden file's lines not written: %d (all the certificate rule's under the folder the operator discards: %s) | "
          "extra: %s | any other line changed: %s" % (len(missing), all("certs" in k[3] for k in missing),
                                                     [compare.show(k) for k in extra], len(changed)))
else:
    # print$ is walked here too: nothing discards it once Snaffler's rules are gone
    shares = ["\\<host>\\" + name for name in ("scripts", "Users", "SYSVOL", "public", "ADMIN$", "print$", "SCCMContentLib$")]
    expected = [("Green", "ReadableShare", "[Share]", share) for share in shares] + [readme]
    good = sorted(written) == sorted(expected)
    print("   written: %d lines | expected: the seven shares' own (print$ too: nothing discards it) and the readme's (%d)" % (
        len(written), len(expected)))
sys.exit(0 if good else 1)
PY
python /ws/rules-add/expected.py add /ws/r-add/Snaffler_2*[0-9].tsv || { echo "   laid over: the golden file's lines less the five under certs, and the readme's, were expected"; rules=1; }
[ "$(cat /ws/r-add/Snaffler_2*[0-9].tsv | wc -l | tr -d ' ')" = "27" ] || { echo "   27 lines were expected laid over"; rules=1; }
python /ws/rules-add/expected.py replace /ws/r-only/Snaffler_2*[0-9].tsv || { echo "   replacing: only the shares' own lines and the readme's were expected"; rules=1; }
echo "exit $rules"

if [ -n "${BIGTARGET:-}" ]; then
echo "== 9. pulling a file of 3 GiB off a share into a hold (the pull plan's own script: a file of any size)"
# What the pull plan's job runs (turboharness/pullfile.py): each file stated first, streamed into
# the hold a chunk at a time, hashed as it goes, and named in a manifest. The server (samba.sh
# big, in a container of its own) has one share with a 3 GiB file of zeros, a small file and a
# folder. What is checked: the manifest's digest against the digest of 3 GiB of zeros; the file
# on the disk, 3 GiB to the byte; the script's peak memory while it pulled (measured ~100 MiB over
# SMB with cyclic collection every 16 chunks, ~30 MiB over NFS; bounded and independent of file
# size); and the two refusals that come before a byte is
# read, each with its numbers: a file over the engagement's budget (--budget), a file the disk
# cannot take with its reserve (--reserve).
pull=0
BIG="$BIGTARGET"
BIGFILE="db-backup-3gb.bak"
mkdir -p /ws/pull
cat > /ws/pull/run.py <<'PY'
import resource
import runpy
import sys
import time

script, argv = sys.argv[1], sys.argv[2:]
sys.argv = [script] + argv
started, code = time.time(), 0
try:
    runpy.run_path(script, run_name="__main__")
except SystemExit as exc:
    code = exc.code or 0
print("PEAK_KB %d SECONDS %d" % (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss, time.time() - started))
sys.exit(code)
PY
PULL="/opt/impacket/bin/python /ws/pull/run.py /app/src/turboharness/pullfile.py"
ZEROS="$(head -c 3221225472 /dev/zero | sha256sum | cut -d' ' -f1)"
echo "-- the server's file is zeros by construction: the digest of 3 GiB of zeros is $ZEROS"
manifest() {   # $1: the directory; prints id status size sha256 why, a row a line
python - "$1" "$ZEROS" <<'PY'
import json, pathlib, sys
found = sorted(pathlib.Path(sys.argv[1]).glob("pull_*.json"))[-1]
for row in json.loads(found.read_text(encoding="utf-8"))["files"]:
    # the digest is ZEROS when it is the digest of 3 GiB of zeros, twelve characters of its own otherwise,
    # and - for a file that was never read
    print(row["id"], row["status"], row["size"], "ZEROS" if row["sha256"] == sys.argv[2] else row["sha256"][:12] or "-", row["why"][:150])
PY
}
for proto in smb nfs; do
  if [ "$proto" = "smb" ]; then
    U="smb2+ntlm-password://jdoe:${SECRET}@${BIG}"; T="backup"
  else
    U="nfs://${BIG}/?privport=1&uid=0&gid=0"; T="/srv/byname/backup"
  fi
  echo "-- over $proto, with the engagement's budget at 20 GiB (a fresh engagement's whole quota):"
  $PULL --out /ws/pull/$proto-out --hold /ws/pull/$proto --timeout 60 --budget 21474836480 "$U" -- \
     "$T\\$BIGFILE" "$T\\notes.txt" "$T\\old\\yesterday.txt" "$T\\not-there.bak" > /ws/pull/$proto.log 2>&1
  echo "exit $? | $(grep -v '^PEAK_KB' /ws/pull/$proto.log | tr '\n' ' ')"
  grep "^PEAK_KB" /ws/pull/$proto.log | sed "s/^/   on $proto: /"
  manifest /ws/pull/$proto-out
  [ "$(manifest /ws/pull/$proto-out | cut -d' ' -f2 | tr '\n' ' ')" = "pulled pulled pulled missing " ] \
    || { echo "   the three files were expected pulled and the fourth missing, over $proto"; pull=1; }
  # the big file to the byte, with the digest of the server's zeros; the small files with a size and a digest
  manifest /ws/pull/$proto-out | grep -q "^f1 pulled 3221225472 ZEROS " \
    || { echo "   the big file was expected pulled, 3221225472 bytes, with the digest of the server's zeros, over $proto"; pull=1; }
  manifest /ws/pull/$proto-out | grep -E "^f[23] pulled [1-9][0-9]* [0-9a-f]{12} " >/dev/null \
    || { echo "   the two small files were expected pulled, each with its size and its own digest, over $proto"; pull=1; }
  cmp /ws/pull/$proto/f2 /ws/pull/$proto/f3 >/dev/null 2>&1 && { echo "   the two small files were expected to differ, over $proto"; pull=1; }
  [ "$(stat -c %s /ws/pull/$proto/f1)" = "3221225472" ] || { echo "   the file in the hold was expected to be 3 GiB to the byte, over $proto"; pull=1; }
  cmp /ws/pull/$proto/f1 /dev/zero 2>&1 | head -1 | grep -q "EOF on" || { echo "   the file in the hold was expected to be the server's zeros, over $proto"; pull=1; }
  if [ "$proto" = "smb" ]; then
    MAX_KB=153600; MAX_LABEL="150 MiB"
  else
    MAX_KB=65536; MAX_LABEL="64 MiB"
  fi
  grep "^PEAK_KB" /ws/pull/$proto.log | awk -v max="$MAX_KB" '$2 >= max { bad = 1 } END { exit bad }' \
    || { echo "   the script's peak memory was expected under $MAX_LABEL while pulling 3 GiB, over $proto"; pull=1; }
  ls -la /ws/pull/$proto | sed "s/^/   /" | cut -c1-110
done
echo "-- a file over the engagement's budget (--budget 1 GiB): never read, said with the numbers"
START="$(date +%s)"
$PULL --out /ws/pull/budget-out --hold /ws/pull/budget --timeout 60 --budget 1073741824 "smb2+ntlm-password://jdoe:${SECRET}@${BIG}" -- \
   "backup\\notes.txt" "backup\\$BIGFILE" > /ws/pull/budget.log 2>&1
echo "exit $? | $(grep -v '^PEAK_KB' /ws/pull/budget.log | tr '\n' ' ') | took $(( $(date +%s) - START )) s"
manifest /ws/pull/budget-out
[ "$(manifest /ws/pull/budget-out | cut -d' ' -f2 | tr '\n' ' ')" = "pulled no_room " ] || { echo "   the small file was expected pulled and the big one no_room"; pull=1; }
manifest /ws/pull/budget-out | grep -Eq "^f2 no_room None - the engagement's file quota leaves 1\.0GiB for this run, the files before it took [0-9.]+[KMGT]?i?B, and the file is 3\.0GiB" \
  || { echo "   the refusal was expected to say what the quota leaves, what came before, and the file's size"; pull=1; }
[ -e /ws/pull/budget/f2 ] && { echo "   nothing of the big file was expected in the hold"; pull=1; }
[ "$(( $(date +%s) - START ))" -lt 15 ] || { echo "   the refused file was expected never to be read: this took seconds, not the pull's time"; pull=1; }
echo "-- a file the disk cannot take with its reserve (--reserve 1 TiB): never read, said with the numbers"
$PULL --out /ws/pull/disk-out --hold /ws/pull/disk --timeout 60 --reserve 1099511627776 "smb2+ntlm-password://jdoe:${SECRET}@${BIG}" -- \
   "backup\\$BIGFILE" > /ws/pull/disk.log 2>&1
echo "exit $? | $(grep -v '^PEAK_KB' /ws/pull/disk.log | tr '\n' ' ')"
manifest /ws/pull/disk-out
manifest /ws/pull/disk-out | grep -Eq "^f1 no_room None - the disk has [0-9.]+[KMGT]?i?B free and keeps 1\.0TiB in reserve, and the file is 3\.0GiB" \
  || { echo "   the refusal was expected to say what is free, what is kept in reserve, and the file's size"; pull=1; }
else
  echo "   NOT SHOWN in this run: BIGTARGET was not given (lab/snaffle/samba.sh big, in a container of its own)"
fi
echo "exit $pull"

[ -n "${BIGTARGET:-}" ] || pull=0
echo "== through the runner's own job (lab/snaffle/plan.py)"
cd /ws && PYTHONPATH=/repo/core/src python /repo/lab/snaffle/plan.py "$TARGET" "$PASSWORD" "${NFSTARGET:-}" "${BIGTARGET:-}"
plan=$?
echo "plan exit $plan"
# exit 0: every case shown and every line right. 1: a line differs, is missing or is extra, or a
# job did not end as it should. 2: all of that is right, but a case could not be shown (the Samba
# share list would not wake; the NFS server was not given).
# (and say which one: a bare exit 1 sent one run looking through 400 lines for nothing)
for flag in first code one kerb over keep dry rules pull plan; do
    eval "value=\$$flag"
    [ "$value" = 0 ] || echo "== exit 1: the case that failed is $flag (its value: $value)"
done
[ "$first" = 0 ] && [ "$code" = 0 ] && [ "$one" = 0 ] && [ "$kerb" = 0 ] && [ "$over" = 0 ] && [ "$keep" = 0 ] && [ "$dry" = 0 ] && [ "$rules" = 0 ] && [ "$pull" = 0 ] && [ "$plan" = 0 ] || exit 1
[ "$unshown" = 0 ] || { echo "== exit 2: right, but the listing case is NOT SHOWN in this run (run it again)"; exit 2; }
[ -n "${NFSTARGET:-}" ] || { echo "== exit 2: right, but NFS is NOT SHOWN in this run (give NFSTARGET)"; exit 2; }
[ -n "${BIGTARGET:-}" ] || { echo "== exit 2: right, but the pull of a 3 GiB file is NOT SHOWN in this run (give BIGTARGET)"; exit 2; }
echo "== exit 0: every case shown"
exit 0
