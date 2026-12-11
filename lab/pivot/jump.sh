#!/bin/sh
# The lab's jump host: an SSH server on its client-segment address (user jdoe, password
# Jump-P@ss-9), and nothing else until the self-test starts the ligolo agent (agent.sh).
set -e
id jdoe >/dev/null 2>&1 || useradd -m -s /bin/bash jdoe
echo 'jdoe:Jump-P@ss-9' | chpasswd
ssh-keygen -A >/dev/null 2>&1
mkdir -p /run/sshd
exec /usr/sbin/sshd -D -e
