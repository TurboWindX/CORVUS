#!/bin/sh
# The lab's agent, on the jump host or the decoy:
#
#   agent.sh start <proxy address> <certificate fingerprint>   (calls the proxy once, no reconnect)
#   agent.sh stop
#
# The self-test runs it detached:  docker compose -f lab/pivot/compose.yaml exec -d jump sh /lab/agent.sh start ...
# The image has no pkill: the process is found through /proc.
case "$1" in
  start) nohup /opt/ligolo-agent -connect "$2" -accept-fingerprint "$3" -reconnect=false >/tmp/agent.log 2>&1 & ;;
  stop)
    for proc in /proc/[0-9]*; do
      if tr '\000' ' ' < "$proc/cmdline" 2>/dev/null | grep -q '[/]opt/ligolo-agent'; then kill "${proc#/proc/}"; fi
    done ;;
  *) echo "usage: agent.sh start <proxy address> <fingerprint> | stop" >&2; exit 2 ;;
esac
