#!/bin/sh
# A share server for lab/snaffle/check.sh: Samba from the distribution, with shares, a user and
# files of the kinds Snaffler's rules look at. Run it inside a container (it can be run again;
# smbd is left running as a daemon):
#
#   docker network create th-snaffle-net
#   docker run -d --name th-snaffle-smb --network th-snaffle-net -v "<repo>:/repo:ro" \
#       debian:bookworm-slim sleep infinity
#   docker exec th-snaffle-smb sh /repo/lab/snaffle/samba.sh
#   docker inspect th-snaffle-smb --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'
#
# With the argument `nolist` the same server refuses to list its shares (the srvsvc pipe is
# switched off), as a host does that blocks the enumeration; start it that way in a second
# container to be sure of that case.
#
# With the argument `big` it is another server altogether: ONE share, `backup`, with a file of
# 3 GiB in it (sparse: zeros, and no space used until something reads it), a small file beside
# it and a folder. For the pull of a file too large for any job result (lab/snaffle/check.sh's
# run 9, and plan.py's pull run); in a container of its own, so that the tree of runs 1-8 is
# not touched. Run ganesha.sh big in the same container afterwards and the share is exported
# over NFS as well (/srv/byname/backup): that container needs /srv as a volume and
# --cap-add DAC_READ_SEARCH, as ganesha.sh's header says.
#
# On listing. This server's share list (NetShareEnum over srvsvc) is nearly never served: smbd
# starts samba-dcerpcd for it on demand, and the worker fails to bind the pipe's socket --
# "bind failed on pipe socket /run/samba/ncalrpc/np/srvsvc: Interrupted system call" -- after
# which the host answers STATUS_OBJECT_NAME_NOT_FOUND. So it was on 2026-12-11 (three servers,
# every time) and on nearly all of 2026-12-12 (48 single requests on two servers, a clean start
# on a third, seventeen rounds of twelve; nothing). Twice it was: at one container's first start,
# and once when twelve requests arrived at once from twelve containers (1 of 12); then it was
# served for about seven minutes, until the worker idled out, and check.sh caught it once
# (EXPECTED.md). What tips it is not known: same image, same package, same memory limit. When it
# is served, every share name comes back with a NUL at its end.
set -e
NOLIST="${1:-}"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null 2>&1
apt-get install -y -qq --no-install-recommends samba samba-common-bin procps >/dev/null 2>&1
if [ "$NOLIST" = "big" ]; then
   # the one-share server with the big file (above); the user and the password are the same
   rm -f /etc/samba/smb.conf
   cat > /etc/samba/smb.conf <<CONF
[global]
   workgroup = LAB
   security = user
   map to guest = Bad User
   passdb backend = tdbsam
   server min protocol = SMB2_02
   logging = file
[backup]
   path = /srv/backup
   read only = no
   browseable = yes
CONF
   id jdoe >/dev/null 2>&1 || useradd -M -s /bin/bash jdoe
   printf '%s\n' 'P@ss-w0rd-7' 'P@ss-w0rd-7' | smbpasswd -a jdoe >/dev/null
   mkdir -p /srv/backup/old
   truncate -s 3221225472 /srv/backup/db-backup-3gb.bak       # 3 GiB, sparse
   printf '%s\n' 'taken before the big one: a small file' > /srv/backup/notes.txt
   printf '%s\n' 'a small file in a folder' > /srv/backup/old/yesterday.txt
   chown -R jdoe:root /srv
   pkill -x smbd 2>/dev/null || true
   sleep 1
   smbd -D --debuglevel=1
   sleep 2
   pgrep -a smbd | head -3
   ls -la /srv/backup /srv/backup/old
   du -sh /srv/backup
   exit 0
fi
rm -f /etc/samba/smb.conf
if [ "$NOLIST" = "nolist" ]; then
   NO_LIST="   rpc_server:srvsvc = disabled"
else
   NO_LIST=""
fi
cat > /etc/samba/smb.conf <<CONF
[global]
   workgroup = LAB
   security = user
   map to guest = Bad User
   passdb backend = tdbsam
   server min protocol = SMB2_02
   logging = file
$NO_LIST
[scripts]
   path = /srv/scripts
   read only = no
   browseable = yes
[Users]
   path = /srv/users
   read only = no
[SYSVOL]
   path = /srv/sysvol
   read only = no
[public]
   path = /srv/public
   read only = no
[ADMIN$]
   path = /srv/admin
   read only = no
[print$]
   path = /srv/print
   read only = no
[SCCMContentLib$]
   path = /srv/sccm
   read only = no
CONF
id jdoe >/dev/null 2>&1 || useradd -M -s /bin/bash jdoe     # (so the script can be run again)
printf '%s\n' 'P@ss-w0rd-7' 'P@ss-w0rd-7' | smbpasswd -a jdoe >/dev/null
mkdir -p /srv/scripts /srv/users/admin /srv/sysvol /srv/public/Windows/System32 /srv/public/locked /srv/admin /srv/print
printf '%s\n' '$user = "CORP\svc_web"' '$pass = "Sm0ke-Pass-2026!"' 'Invoke-Something -Credentials $pass' > /srv/scripts/reset.ps1
printf '%s\n' '<?xml version="1.0"?>' '<unattend><Password><Value>Xml-Pass-1</Value></Password></unattend>' > /srv/sysvol/unattend.xml
printf '%s\n' 'connectionString="Server=dc01;User Id=sa;Password=Sql-Pass-9;"' > /srv/scripts/web.config
head -c 300 /dev/urandom > /srv/users/admin/vault.kdbx
printf '%s\n' '[connection]' 'password = Vnc-Pass-3' > /srv/users/admin/vnc.ini
printf '%s\n' 'a readme with nothing in it' > /srv/public/readme.txt
# The edge files lab/snaffle/EXPECTED.md names (added with CORVUS's own classifier):
printf '%s\r\n' '$password = "Crlf-Pass-5"' '$path = "C:\temp"' > /srv/scripts/crlf.ps1     # CR LF and a backslash in the text
: > /srv/public/empty.kdbx                                                              # 0 bytes: its name is still a hit
head -c 10485761 /dev/zero > /srv/public/big.vmdk                                       # one byte over the 10 MB limit
# (a mark is written with octal escapes: this shell's printf does not read \x, and the first
# version of these lines wrote the twelve characters '\xff\xfe' in front of every file)
printf '\377\376' > /srv/users/admin/utf16.ps1                                      # UTF-16, with its mark
printf '%s' '$password = "U16-Pass-6"' | iconv -f UTF-8 -t UTF-16LE >> /srv/users/admin/utf16.ps1
printf 'k' > /srv/public/Windows/System32/x.kdbx                                       # under a discarded path
printf 'k' > /srv/admin/admin.kdbx                                                      # the ADMIN$ share: Black by name
printf 'k' > /srv/print/driver.kdbx                                                     # print$: discarded
printf 'k' > /srv/public/locked/locked.kdbx                                             # a directory jdoe cannot list
# The files of Snaffler's whole behaviour (added with the engine bundle, 2026-12-12; EXPECTED.md):
mkdir -p /srv/public/sdk /srv/public/certs /srv/sccm/DataLib/LabApp /srv/sccm/FileLib/ABCD /srv/sccm/FileLib/ZZZZ
printf '\357\273\277' > /srv/public/utf8bom.ps1                                        # UTF-8 with its mark
printf '%s\n' '$password = "U8-Pass-8"' >> /srv/public/utf8bom.ps1
printf '\376\377' > /srv/public/utf16be.ps1                                           # UTF-16, big endian, with its mark
printf '%s' '$password = "U16BE-Pass-11"' | iconv -f UTF-8 -t UTF-16BE >> /srv/public/utf16be.ps1
printf '\377\376\000\000' > /srv/public/utf32.ps1                                      # UTF-32, with its mark
printf '%s' '$password = "U32-Pass-12"' | iconv -f UTF-8 -t UTF-32LE >> /srv/public/utf32.ps1
printf '%s' '$password = "U16NoBom-Pass-14"' | iconv -f UTF-8 -t UTF-16LE > /srv/public/utf16nobom.ps1   # no mark: not read as text
printf '%s\n' 'interface ICredentialProvider {}' > /srv/public/sdk/credentialprovider.idl   # a PostMatch rule drops it
cp /repo/lab/snaffle/certs/* /srv/public/certs/                                          # the certificate rule (fixtures kept in the repository)
head -c 10485761 /dev/zero > /srv/public/big.ps1                                         # too large, and only a relay names it: no line
printf 'k' > /srv/sccm/FileLib/ZZZZ/unpointed.kdbx                                       # in the file library, pointed at by nothing: not walked
printf '%s\n' '[File]' 'Hash=ABCDEF0123456789ABCDEF0123456789ABCDEF01' > /srv/sccm/DataLib/LabApp/Deploy.ps1.INI
printf '%s\n' '$password = "Sccm-Pass-13"' > /srv/sccm/FileLib/ABCD/ABCDEF0123456789ABCDEF0123456789ABCDEF01
printf '%s\n' 'not a pointer' > /srv/sccm/DataLib/LabApp/notes.txt                        # in DataLib, and not a pointer
printf '%s\n' '[File]' 'Hash=0123456789ABCDEF0123456789ABCDEF01' > /srv/sccm/DataLib/LabApp/Gone.ps1.INI   # points at nothing there
chown -R jdoe:root /srv
chown -R root:root /srv/public/locked && chmod 700 /srv/public/locked
pkill -x smbd 2>/dev/null || true
sleep 1
smbd -D --debuglevel=1
sleep 2
pgrep -a smbd | head -3
