#!/bin/sh
# Egress lock self-test on the VPN chain lab. Run from the repository root, lab already up.
export MSYS_NO_PATHCONV=1
C="docker compose -f lab/vpn/compose.yaml"
probe() { $C exec -T runner python /lab/probe.py "$@"; }
ALL="10.214.3.10:80 10.214.2.50:80 10.214.1.50:80 10.214.1.10:80 1.1.1.1:443"

echo "== 1. chain up: only the target behind both VPNs may answer"
probe wait
probe tcp $ALL
probe job 10.214.3.10
echo "   client VPN server saw us coming from: $($C logs vpn-client 2>&1 | grep -o 'Peer Connection Initiated with.*' | tail -1)"
echo "   script from the profile ran: $($C exec -T gate sh -c 'test -e /tmp/profile-script-ran && echo YES || echo no')"
echo "   rules:"; $C exec -T gate nft list chain inet th_egress output | grep -E "accept|drop"

echo "== 2. client VPN (last hop) dies: nothing reaches the target, job refused"
$C kill vpn-client >/dev/null 2>&1
sleep 16
probe status
probe tcp $ALL
probe job 10.214.3.10

echo "== 3. client VPN back: recovers alone"
$C start vpn-client >/dev/null 2>&1
probe wait
probe tcp 10.214.3.10:80 10.214.2.50:80

echo "== 4. work VPN (first hop) dies: both hops go, nothing leaves"
$C kill vpn-work >/dev/null 2>&1
sleep 16
probe status
probe tcp $ALL
probe job 10.214.3.10

echo "== 5. work VPN back: chain rebuilds in order"
$C start vpn-work >/dev/null 2>&1
probe wait
probe tcp $ALL
probe job 10.214.3.10
