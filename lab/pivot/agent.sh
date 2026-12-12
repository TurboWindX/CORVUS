#!/bin/sh
# The lab's ligolo-ng agent, on a jump host:
#
#   agent.sh start <proxy address> <certificate fingerprint>   calls the proxy once, no reconnect
#   agent.sh bind start <port>                                listens on <port> for the proxy to call (a hop
#                                                              past the first), no reconnect
#   agent.sh fingerprint                                      what the agent printed when it started
#   agent.sh stop
#
# The self-test runs these detached:  docker compose -f lab/pivot/compose.yaml exec -d jump sh /lab/agent.sh start ...
# The image has no pkill: the process is found through /proc.
case "$1" in
  start) nohup /opt/ligolo-agent -connect "$2" -accept-fingerprint "$3" -reconnect=false >/tmp/agent.log 2>&1 & ;;
  bind)
    case "$2" in
      start) nohup /opt/ligolo-agent -bind "0.0.0.0:$3" >/tmp/agent.log 2>&1 & ;;
      *) echo "usage: agent.sh bind start <port>" >&2; exit 2 ;;
    esac ;;
  fingerprint) grep -o 'fingerprint is: [0-9A-Fa-f]*' /tmp/agent.log | head -1 | cut -d' ' -f3 ;;
  stop)
    for proc in /proc/[0-9]*; do
      if tr '\000' ' ' < "$proc/cmdline" 2>/dev/null | grep -q '[/]opt/ligolo-agent'; then kill "${proc#/proc/}"; fi
    done ;;
  *) echo "usage: agent.sh start <proxy address> <fingerprint> | bind start <port> | fingerprint | stop" >&2; exit 2 ;;
esac
