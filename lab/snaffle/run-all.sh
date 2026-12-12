#!/bin/sh
# One run of the share classifier's lab check, both servers, then everything torn down.
# Lab only, from the repository's root:   sh lab/snaffle/run-all.sh
# The log is /tmp/snaffle_check.log; its last line is the check's own exit word.
set -u
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
cd "$(dirname "$0")/../.."
REPO="$(pwd -W)"
NET=th-snaffle-nfs-net
docker rm -f th-snaffle-smb th-snaffle-nfs th-snaffle-big >/dev/null 2>&1
docker network rm "$NET" >/dev/null 2>&1
docker volume rm th-snaffle-nfs-srv th-snaffle-big-srv >/dev/null 2>&1
docker network create "$NET" >/dev/null 2>&1
# the big-file server (run 9 and plan.py's pull run): one share with a file of 3 GiB, over SMB and
# over NFS from the one container, which needs /srv as a volume and the capability ganesha.sh names
docker run -d --name th-snaffle-big --network "$NET" --cap-add DAC_READ_SEARCH \
    -v "$REPO:/repo:ro" -v th-snaffle-big-srv:/srv debian:bookworm-slim sleep infinity >/dev/null 2>&1
docker run -d --name th-snaffle-nfs --network "$NET" --cap-add DAC_READ_SEARCH \
    -v "$REPO:/repo:ro" -v th-snaffle-nfs-srv:/srv debian:bookworm-slim sleep infinity >/dev/null 2>&1
docker run -d --name th-snaffle-smb --network "$NET" -v "$REPO:/repo:ro" debian:bookworm-slim sleep infinity >/dev/null 2>&1
docker exec th-snaffle-nfs sh /repo/lab/snaffle/ganesha.sh > /tmp/ganesha_setup.log 2>&1; echo "ganesha setup exit=$?"
docker exec th-snaffle-smb sh /repo/lab/snaffle/samba.sh > /tmp/samba_setup.log 2>&1; echo "samba setup exit=$?"
docker exec th-snaffle-big sh /repo/lab/snaffle/samba.sh big > /tmp/samba_big_setup.log 2>&1; echo "samba big setup exit=$?"
docker exec th-snaffle-big sh /repo/lab/snaffle/ganesha.sh big > /tmp/ganesha_big_setup.log 2>&1; echo "ganesha big setup exit=$?"
BIG=$(docker inspect th-snaffle-big --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')
NFS=$(docker inspect th-snaffle-nfs --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')
SMB=$(docker inspect th-snaffle-smb --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')
ok=0
# NOWAKE=1 skips the wake: faster, and the check then ends 2 when all else is right
if [ "${NOWAKE:-0}" != "1" ]; then
    for try in 1 2 3; do
        out=$(sh lab/snaffle/wake.sh "$SMB" NET="$NET" 2>&1 | tail -1)
        case "$out" in *"is being served"*) ok=1; break;; esac
    done
fi
echo "wake ok=$ok (samba $SMB, nfs $NFS)"
docker run --rm --network "$NET" --memory 768m -v "$REPO:/repo:ro" -e TARGET="$SMB" -e NFSTARGET="$NFS" -e BIGTARGET="$BIG" \
    turboharness-runner sh /repo/lab/snaffle/check.sh > /tmp/snaffle_check.log 2>&1
echo "check exit=$?"
docker rm -f th-snaffle-smb th-snaffle-nfs th-snaffle-big >/dev/null 2>&1
docker network rm "$NET" >/dev/null 2>&1
docker volume rm th-snaffle-nfs-srv th-snaffle-big-srv >/dev/null 2>&1
echo "lab removed"
