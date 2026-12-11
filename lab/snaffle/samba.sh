#!/bin/sh
# A share server for lab/snaffle/smoke.sh: Samba from the distribution, with shares, a user and
# files of the kinds Snaffler's rules look at. Run it once inside a container:
#
#   docker network create th-snaffle-net
#   docker run -d --name th-snaffle-smb --network th-snaffle-net -v "<repo>:/repo:ro" \
#       debian:bookworm-slim sleep infinity
#   docker exec th-snaffle-smb sh /repo/lab/snaffle/samba.sh
#   docker inspect th-snaffle-smb --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'
#
# This server serves the FILES of its shares (which is what smoke.sh needs past the enumeration:
# known_shares.py), but under Docker Desktop it does NOT enumerate them: smbd spawns
# samba-dcerpcd and its rpcd_* workers on demand, and the workers fail with
# "bind failed on pipe socket /run/samba/ncalrpc/np/<pipe>: Interrupted system call" -- on
# bookworm (Samba 4.17) as on trixy (4.23), with or without the default seccomp filter. NetExec
# then reports STATUS_OBJECT_NAME_NOT_FOUND, exactly as against impacket's smbserver.py, which
# has no srvsvc pipe at all. So share enumeration stays unverified here; it needs a host that
# serves it (a Windows machine, or Samba outside this Docker).
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null 2>&1
apt-get install -y -qq --no-install-recommends samba samba-common-bin procps >/dev/null 2>&1
rm -f /etc/samba/smb.conf
cat > /etc/samba/smb.conf <<'CONF'
[global]
   workgroup = LAB
   security = user
   map to guest = Bad User
   passdb backend = tdbsam
   server min protocol = SMB2_02
   logging = file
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
CONF
useradd -M -s /usr/sbin/nologin jdoe
printf '%s\n' 'P@ss-w0rd-7' 'P@ss-w0rd-7' | smbpasswd -a jdoe >/dev/null
mkdir -p /srv/scripts /srv/users/admin /srv/sysvol /srv/public
printf '%s\n' '$user = "CORP\svc_web"' '$pass = "Sm0ke-Pass-2026!"' 'Invoke-Something -Credentials $pass' > /srv/scripts/reset.ps1
printf '%s\n' '<?xml version="1.0"?>' '<unattend><Password><Value>Xml-Pass-1</Value></Password></unattend>' > /srv/sysvol/unattend.xml
printf '%s\n' 'connectionString="Server=dc01;User Id=sa;Password=Sql-Pass-9;"' > /srv/scripts/web.config
head -c 300 /dev/urandom > /srv/users/admin/vault.kdbx
printf '%s\n' '[connection]' 'password = Vnc-Pass-3' > /srv/users/admin/vnc.ini
printf '%s\n' 'a readme with nothing in it' > /srv/public/readme.txt
chown -R jdoe:root /srv
pkill -x smbd 2>/dev/null || true
sleep 1
smbd -D --debuglevel=1
sleep 2
pgrep -a smbd | head -3
