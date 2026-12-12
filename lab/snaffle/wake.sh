#!/bin/sh
# Get the lab's Samba to serve its share list, from the host that runs docker. Lab only.
#
#   sh lab/snaffle/wake.sh <lab ip> [password] [rounds]
#   docker run --rm --network th-snaffle-net -v "<repo>:/repo:ro" -e TARGET=<lab ip> \
#       turboharness-runner sh /repo/lab/snaffle/check.sh      # at once: it is served for some minutes
# NET names the docker network the lab servers are on, when it is not th-snaffle-net.
#
# The lab's Samba starts its RPC worker on demand, and the worker fails to bind the srvsvc pipe's
# socket on nearly every start (lab/snaffle/samba.sh says what is known). What has worked, a few
# times in some twenty tries on 2026-12-12, is twelve requests at once from twelve SEPARATE
# containers: one worker in the burst binds the socket, 1 of 12 answers, and that worker then
# serves the share list until it idles out. From inside one container -- threads, processes, with
# CPU load in the server's container -- it never took (wake-list.py, which check.sh tries first).
#
# Run this from the repository's root. It starts twelve containers a round, up to `rounds` rounds
# (6 by default), prints each round's count, and exits 0 as soon as one was answered.
TARGET="${1:?the lab server's address}"
PASSWORD="${2:-P@ss-w0rd-7}"
ROUNDS="${3:-6}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
round=1
while [ "$round" -le "$ROUNDS" ]; do
  i=1
  while [ "$i" -le 12 ]; do
    docker run --rm --network "${NET:-th-snaffle-net}" -v "$(pwd -P):/repo:ro" --entrypoint /opt/impacket/bin/python \
      turboharness-runner /repo/lab/snaffle/wake-list.py "$TARGET" "$PASSWORD" 1 > "$work/$i.txt" 2>&1 &
    i=$((i + 1))
  done
  wait
  answered=$(cat "$work"/*.txt | grep -c "^[1-9] of 12\|([0-9]* shares)")
  echo "round $round: $(head -n 1 "$work/1.txt")"
  if [ "$answered" -gt 0 ]; then
    echo "the share list is being served: run check.sh now"
    exit 0
  fi
  round=$((round + 1))
done
echo "the share list was not served in $ROUNDS rounds of twelve containers"
exit 1
