#!/bin/sh
# User name and password check for the lab's "client" VPN server.
[ "$username" = "lab" ] && [ "$password" = "$(cat /lab/generated/servers/client/password)" ]
