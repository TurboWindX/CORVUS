#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
echo "--- wsl.conf ---"; cat /etc/wsl.conf 2>/dev/null || true
echo "--- apt ---"
apt-get update -qq
apt-get install -y -qq ca-certificates curl >/dev/null
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
echo "docker key fingerprint: $(gpg --show-keys --with-colons /etc/apt/keyrings/docker.asc 2>/dev/null | awk -F: '/^fpr/ {print $10; exit}')"
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable" > /etc/apt/sources.list.d/docker.list
apt-get update -qq
apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
echo "--- result ---"
docker --version; docker compose version
echo "pid 1: $(ps -p 1 -o comm=)"
systemctl is-enabled docker 2>&1 || true
systemctl is-active docker 2>&1 || true
docker info --format 'server {{.ServerVersion}} storage {{.Driver}} cgroup {{.CgroupVersion}}' 2>&1 || true
df -h / | tail -1
