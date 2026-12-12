#!/bin/sh
# With the argument `big`, in the container where samba.sh big has run (its header says: /srv a
# volume, --cap-add DAC_READ_SEARCH), it exports that one share alone, /srv/byname/backup.
#
# An NFSv3 server for lab/snaffle/check.sh: nfs-ganesha (Debian's package) exporting the same
# files as the Samba lab server (lab/snaffle/samba.sh). Run once inside a container:
#
#   docker network create th-snaffle-net
#   docker run -d --name th-snaffle-nfs --network th-snaffle-net --cap-add DAC_READ_SEARCH \
#       -v "<repo>:/repo:ro" -v th-snaffle-nfs-srv:/srv debian:bookworm-slim sleep infinity
#   docker exec th-snaffle-nfs sh /repo/lab/snaffle/ganesha.sh
#   docker inspect th-snaffle-nfs --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'
#
# The files are samba.sh's (the part of it that lays them down), so the tree is the Samba lab's
# tree and the same lines are expected; the exports are the directories Samba serves as shares,
# under the same names (/Users, /ADMIN$, /print$, /SCCMContentLib$...: copies under /srv/byname),
# so that the share rules and the content library are found by name over NFS as over SMB.
# NFSv3 over TCP with AUTH_SYS (SecType sys), which is what CORVUS's own client speaks. The log
# is /tmp/ganesha.log inside the container.
#
# What stopped it on the way here (2026-12-12), most of it silent from the outside: no
# /var/run/ganesha for its pid file; no FSAL block in an EXPORT; no vfs module (the package
# nfs-ganesha-vfs); its file handles want a filesystem that can name them -- on the container's
# own overlay it answers "Operation not supported" for every export, so /srv is a docker volume
# of its own -- and, on a volume, opening by handle wants CAP_DAC_READ_SEARCH, which Docker does
# not give by default (every listing then came back NFS3ERR_PERM). The mount daemon is fixed to
# 20048 (MNT_Port): Debian's rpcbind listens on nothing without systemd's sockets, so no port
# mapper answers on 111 here, which is also what a firewall that drops 111 looks like.
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null 2>&1
MODE="${1:-}"
apt-get install -y -qq --no-install-recommends nfs-ganesha nfs-ganesha-vfs rpcbind procps >/dev/null 2>&1
id jdoe >/dev/null 2>&1 || useradd -M -s /bin/bash jdoe
if [ "$MODE" = "big" ]; then
   # the one-share server with the 3 GiB file, which samba.sh big laid down before this (in the
   # same container): exported under the share's name, like any other
   NAMES="backup:backup"
else
   # the files, exactly as samba.sh lays them down (from its mkdir to the line before smbd is touched)
   sed -n '/^mkdir -p \/srv\/scripts/,/^pkill -x smbd/p' /repo/lab/snaffle/samba.sh | sed '$d' > /tmp/files.sh
   sh /tmp/files.sh
   NAMES="scripts:scripts users:Users sysvol:SYSVOL public:public admin:ADMIN$ print:print$ sccm:SCCMContentLib$"
fi
# ... and the same tree once more under the names Samba serves it by, which is what the server
# exports: for NFSv3 an export is a directory's own path (a Pseudo path is for version 4), so
# /srv/users is "users" to a client unless the directory itself is called Users
mkdir -p /srv/byname
for pair in $NAMES; do
  cp -a "/srv/${pair%%:*}" "/srv/byname/${pair#*:}"       # (a sparse file stays sparse: GNU cp keeps its holes)
done
mkdir -p /etc/ganesha /var/run/ganesha /var/log/ganesha /run/rpcbind
# the port mapper: the daemon exits when it has none to register with, even one that -- as
# Debian's does without systemd's sockets -- listens on no network port at all
pgrep -x rpcbind >/dev/null 2>&1 || (rpcbind -w >/tmp/rpcbind.out 2>&1 &)
sleep 2
cat > /etc/ganesha/ganesha.conf <<'CONF'
NFS_CORE_PARAM {
    NFS_Port = 2049;
    MNT_Port = 20048;
    NFS_Server_Recovery_Queue_Size = 62;
    NFS_Server_Threads = 8;
    NFS_V3_OP_Default_Timeout = 15;
}
NFS_KRB5 {
    Active_krb5 = false;
}
EXPORT_DEFAULTS {
    Transports = TCP;
    Protocols = 3;
    SecType = sys;
    Access_Type = RW;
}
CONF
# one EXPORT a share: its directory under /srv/byname, by the name Samba serves it by
id=1
for pair in $NAMES; do
  cat >> /etc/ganesha/ganesha.conf <<EXPORT
EXPORT {
    Export_Id = $id;
    Path = "/srv/byname/${pair#*:}";
    Pseudo = "/${pair#*:}";
    FSAL { Name = VFS; }
}
EXPORT
  id=$((id + 1))
done
grep -c "^EXPORT {" /etc/ganesha/ganesha.conf
pkill -x ganesha.nfsd 2>/dev/null || true
sleep 1
cd /tmp
# it has exited on its first start in a new container (after "Cannot register NFS V3 on UDP",
# exit 2) and run on the second: tried up to four times, as long as it takes to stay up
try=0
while [ "$try" -lt 4 ]; do
  ganesha.nfsd -F -L /tmp/ganesha.log -f /etc/ganesha/ganesha.conf >/tmp/ganesha.out 2>&1 &
  try=$((try + 1))
  sleep 7
  pgrep -x ganesha.nfsd >/dev/null && break
done
pgrep -a ganesha.nfsd | grep -v defunct | head -2
tail -60 /tmp/ganesha.log | grep -c "Lookup failed" || true
tail -60 /tmp/ganesha.log | grep -E "NFS SERVER INITIALIZED|Lookup failed" | cut -c100-230 | tail -3
