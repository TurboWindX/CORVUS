#!/bin/sh
# OpenVPN server for the chain lab: $1 = server name, $2 = its tunnel network.
set -e
nft add table ip nat
nft 'add chain ip nat post { type nat hook postrouting priority 100 ; }'
nft add rule ip nat post ip saddr "$2" masquerade
exec openvpn --cd "/lab/generated/servers/$1" --config server.conf
