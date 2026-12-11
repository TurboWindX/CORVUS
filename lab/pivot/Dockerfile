# The pivot lab's jump host and decoy: the harness's tools image plus the ligolo-ng agent that
# calls the gate's proxy. The agent is for the lab's own containers only; the harness never puts
# it on a target (the operator places it, with the command the approval card renders).
#
#   docker compose -f lab/pivot/compose.yaml build gate
#   docker build -f lab/pivot/Dockerfile -t th-pivotlab-jump .
FROM th-pivotlab-tools

# ligolo-ng agent (nicocha30/ligolo-ng v0.9.3), the release archive of one version, by digest.
ADD --checksum=sha256:4d764f993075582784005a3abf51f281cdb87a774cb3a794672d09af9481c4b6 \
    https://github.com/nicocha30/ligolo-ng/releases/download/v0.9.3/ligolo-ng_agent_0.9.3_linux_amd64.tar.gz /tmp/ligolo-agent.tar.gz
RUN mkdir -p /tmp/ligolo-extract \
    && tar xzf /tmp/ligolo-agent.tar.gz -C /tmp/ligolo-extract \
    && install -m 0755 /tmp/ligolo-extract/agent /opt/ligolo-agent \
    && rm -rf /tmp/ligolo-extract /tmp/ligolo-agent.tar.gz \
    && /opt/ligolo-agent -version

# An SSH server, for the `ssh_tun` transport. The distribution's package floats with the
# distribution: this is a lab host, not something the harness ships.
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-server \
    && rm -rf /var/lib/apt/lists/* \
    && test -x /usr/sbin/sshd
