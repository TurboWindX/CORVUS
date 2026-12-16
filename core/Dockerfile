# Build context is the repository root (see compose.yaml).

FROM node:26-alpine@sha256:86e5f875d14818ce8131f24a3e8936c20694140045b8f03b645e60534852424e AS gui
WORKDIR /gui
COPY gui/package.json gui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY gui/ ./
RUN npm run build

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH" \
    UV_PYTHON_DOWNLOADS=never
WORKDIR /app
# Python dependencies come from uv.lock, not a fresh resolution of pyproject.toml: the same
# versions in every build. uv itself is pinned so the lock cannot be re-resolved by a newer
# resolver, and the dependency layer sits above the source copy so a code edit reuses it.
RUN pip install --no-cache-dir uv==0.13.15
COPY core/pyproject.toml core/uv.lock ./
RUN uv sync --frozen --no-dev --no-cache --no-install-project
COPY core/src ./src
RUN uv sync --frozen --no-dev --no-cache

# Core: policy, playbooks, evidence, API, MCP endpoint, GUI. Never touches targets.
FROM base AS core
COPY --from=gui /gui/dist /app/gui
RUN groupadd --system --gid 10001 th && useradd --system --uid 10001 --gid 10001 th \
    && mkdir -p /data /engagements /run/corvus-gate /run/corvus-assistant-gate \
    && chown th:th /data /engagements \
    && chown 0:10001 /run/corvus-gate /run/corvus-assistant-gate \
    && chmod 2750 /run/corvus-gate /run/corvus-assistant-gate
USER th
ENV TH_GUI_DIR=/app/gui TH_DATA_DIR=/data TH_BIND=0.0.0.0
CMD ["python", "-m", "turboharness", "core"]

# Assistant: unmodified Claude Code plus the small service that runs it for the chat panel.
# Claude Code is installed outside the home directory, which is a volume (sign-in, sessions).
# The base Python image is used directly, NOT the harness base stage: the slower installs below
# (apt, Claude Code, Codex, Antigravity, caveman) must sit above the source copy, or every Python edit busts
# them. The harness's own venv is copied in at the end, after they are built.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS assistant-base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates nodejs \
    && rm -rf /var/lib/apt/lists/*
# Pinned Claude Code CLI version (not the floating `stable` channel), checked at build time.
RUN HOME=/opt/claude bash -c 'curl -fsSL https://claude.ai/install.sh | bash -s 2.1.332' \
    && ln -s /opt/claude/.local/bin/claude /usr/local/bin/claude \
    && chmod -R a+rX /opt/claude \
    && claude --version
# OpenAI Codex CLI (rust-v0.177.3, static musl binary pinned by SHA-256) so ChatGPT Plus/Pro
# subscribers can sign in with `codex login --device-auth` and run Raven or Crows under the
# same MCP-only, zero-shell guardrails as Claude Code. The release also holds a second program,
# codex-code-mode-host, that runs JavaScript the model writes. It is left out on purpose: CORVUS
# has the model call its tools as plain functions (turboharness/codex_cli.py), and a test keeps
# this file from installing that program. Before moving the version: core/scripts/codex_fence_check.py.
ADD --checksum=sha256:bd983f2a0525cef736287e86eccc741b51867252eea891ecc2967ad6c83e191a \
    https://github.com/openai/codex/releases/download/rust-v0.177.3/codex-x86_64-unknown-linux-musl.tar.gz /tmp/codex.tar.gz
RUN mkdir -p /tmp/codex-extract \
    && tar xzf /tmp/codex.tar.gz -C /tmp/codex-extract \
    && install -m 0755 /tmp/codex-extract/codex-x86_64-unknown-linux-musl /usr/local/bin/codex \
    && rm -rf /tmp/codex-extract /tmp/codex.tar.gz \
    && codex --version
# Google Antigravity CLI (1.5.30, the glibc build, pinned by SHA-256). Google's installer takes no
# version and installs whatever is newest, so the release archive is fetched by its own versioned
# URL. The harness's fence for this CLI (core/src/turboharness/agy_cli.py) was proven at THIS
# version and rests on behaviour the CLI does not document: before moving the pin, run the proof
# again (core/scripts/agy_fence_check.py, with a signed-in CLI). The CLI replaces its own binary
# in the background unless AGY_CLI_DISABLE_AUTO_UPDATE is set (below, and again in its
# environment by the harness); the binary is root's here, so it could not anyway.
ADD --checksum=sha256:716f4af3c71492cb6b42a71bce39cce7f861c301f6919ba5348c295adb036060 \
    https://storage.googleapis.com/antigravity-public/antigravity-cli/1.5.30-6546581994995712/linux-x64/cli_linux_x64.tar.gz /tmp/agy.tar.gz
RUN mkdir -p /tmp/agy-extract \
    && tar xzf /tmp/agy.tar.gz -C /tmp/agy-extract antigravity \
    && install -m 0755 /tmp/agy-extract/antigravity /usr/local/bin/agy \
    && rm -rf /tmp/agy-extract /tmp/agy.tar.gz \
    && test "$(HOME=/tmp/agy-home agy --version)" = "1.5.30" \
    && rm -rf /tmp/agy-home
# The caveman plugin (JuliusBrussee/caveman), for the brain's chat with the operator. The operator
# workspace enables it (operator/.claude/settings.json) and its rule is in operator/CLAUDE.md:
# short answers for chat, full sentences for everything the harness stores. The plugin acts
# through two Node hooks (SessionStart and UserPromptSubmit), which fire whatever --tools is set
# to, so it works under the brain's launch flags. Three things were missing until 2026-12-11 and
# the plugin never loaded: no Node on the image, no git to clone the marketplace with, and a home
# directory that is a volume (empty on first start, hiding anything built under it). So: Node
# with the other packages above; the plugin at ONE commit (the one the workspace pins), by the
# digest of its archive; and a start script that seeds it into the volume
# (core/assistant-plugins/seed.py: the files and the three records Claude Code reads).
# TH_ASSISTANT_CAVEMAN=0 in the environment takes it out again. The build-time checks are that
# Node runs and that the plugin's manifests are where the seeder looks for them.
ADD --checksum=sha256:990a66d13e236756884f8a6d2218e0da27b54f008a30dc52acbd5b34edcfed33 \
    https://codeload.github.com/JuliusBrussee/caveman/tar.gz/ef6050c5e1848b6880ff47c32ade1a608a64f85e /tmp/caveman.tar.gz
RUN mkdir -p /opt/th-plugins/caveman \
    && tar xzf /tmp/caveman.tar.gz -C /opt/th-plugins/caveman --strip-components=1 \
    && rm /tmp/caveman.tar.gz \
    && rm -rf /opt/th-plugins/caveman/evals /opt/th-plugins/caveman/benchmarks \
              /opt/th-plugins/caveman/tests /opt/th-plugins/caveman/docs \
    && test -f /opt/th-plugins/caveman/.claude-plugin/plugin.json \
    && test -f /opt/th-plugins/caveman/.claude-plugin/marketplace.json \
    && test -f /opt/th-plugins/caveman/hooks/caveman-activate.js \
    && chmod -R a+rX /opt/th-plugins
COPY core/assistant-plugins/seed.py core/assistant-plugins/entrypoint.sh /opt/th-plugins/
RUN chmod 755 /opt/th-plugins/entrypoint.sh /opt/th-plugins/seed.py \
    && node --version

# The harness venv (and source) arrives here, after every slow install above: a Python edit
# re-copies /app (cheap) without reinstalling apt, Claude Code, Codex or caveman.
FROM assistant-base AS assistant
COPY --from=base /app /app
ENV PATH="/app/.venv/bin:$PATH"
COPY operator/ /workspace/
RUN useradd --system --uid 10002 --create-home --home-dir /home/th th \
    && ln -sf /workspace/CLAUDE.md /workspace/AGENTS.md \
    && mkdir -p /home/th/.claude /home/th/.codex /home/th/.gemini /home/th/.th-assistant && chown -R th /home/th && chmod -R a+rX /workspace
USER th
ENV HOME=/home/th DISABLE_AUTOUPDATER=1 AGY_CLI_DISABLE_AUTO_UPDATE=true TH_ASSISTANT_WORKSPACE=/workspace
WORKDIR /workspace
ENTRYPOINT ["/opt/th-plugins/entrypoint.sh"]
CMD ["python", "-m", "turboharness", "assistant"]

# NetExec is not on PyPI and at v1.5.1 pins its deps (certipy-ad, impacket, oscrypto,
# pynfsclient) to git URLs that pip will not resolve from a wheel build (the direct-URL form
# is mangled to an "unavailable" version). Rather than fight its packaging, its OFFICIAL
# prebuilt image is used as a COPY source: it is python:3.13-slim-bookworm, the same ABI as
# this base, so its compiled extensions load here. It is referenced only as a build source;
# the offensive tool is never executed at build time. Pinned by digest so the image is
# reproducible and cannot change under us. The argv in netexec.py, kerberoast.py and
# certipy.py is verified against NetExec v1.5.x / its certipy-ad fork.
FROM ghcr.io/pennyw0rth/netexec:latest@sha256:fb6871f347f99233dfcb334b2bb4578f462c0d73499fff9ec59e24528b42c3f9 AS nxc-src

# The tools, on the bare Python image and under a stage of their own. The harness's own code goes
# in on top of them at the very end (the runner stage below): installing the tools takes minutes,
# and while they sat above the code every change to the code reinstalled all of them.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS tools
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       nmap iproute2 nftables openvpn wireguard-tools openssl libxml2 libxslt1.1 libffi8 openssh-client \
    && rm -rf /var/lib/apt/lists/*
# NetExec (`nxc`) from NetExec's official image. Its whole Python environment is copied into
# an isolated /opt/nxc so its many deps never mix with (or downgrade) the core's own
# site-packages; a wrapper puts nxc on PATH and sets PYTHONPATH to /opt/nxc so it imports its
# own copies, while the system python that runs turboharness is untouched. recon_asrep and
# kerberoast exec nxc.
# NetExec ships inside its own venv at /usr/src/netexec/.venv in the official image; the whole
# venv is copied to /opt/nxc so its deps stay isolated from the core's. The venv's python is
# invoked explicitly (the copied console script's shebang points at the old path), and the
# venv locates its own site-packages from /opt/nxc regardless of where it was built. The
# build-time import check fails the build if the environment is wrong; it imports the module,
# it does not run the tool.
COPY --from=nxc-src /usr/src/netexec/.venv /opt/nxc
RUN printf '#!/bin/sh\nexec /opt/nxc/bin/python /opt/nxc/bin/nxc "$@"\n' > /usr/local/bin/nxc \
    && chmod +x /usr/local/bin/nxc \
    && /opt/nxc/bin/python -c "import nxc.netexec"
# Certipy (`certipy find`) is ly4k's certipy-ad from PyPI, in its own venv so its deps never
# mix with the core's. NetExec bundles a fork for its own internal use; for standalone ADCS
# enumeration the published tool is the one certipy.py's argv is verified against. certipy_find
# execs certipy.
RUN python3 -m venv /opt/certipy \
    && /opt/certipy/bin/pip install --no-cache-dir certipy-ad==5.1.0 \
    && printf '#!/bin/sh\nexec /opt/certipy/bin/certipy "$@"\n' > /usr/local/bin/certipy \
    && chmod +x /usr/local/bin/certipy \
    && /opt/certipy/bin/python -c "import certipy"
# ntlmrelayx (the relay listener) from impacket, for the relay subsystem. impacket is on PyPI but
# ships its example tools as BARE SCRIPTS (setup.py: scripts=glob('examples/*.py')), so the tool is
# installed as the file `ntlmrelayx.py` -- NOT a console_scripts `impacket-ntlmrelayx` -- which is
# exactly what relay.py's argv invokes. Its own venv keeps impacket's deps off the core's
# site-packages; a PATH wrapper named `ntlmrelayx.py` runs the venv python explicitly (the script's
# shebang points at the venv). The coercion trigger (`nxc -M coerce_plus`) is a NetExec module,
# already present in /opt/nxc -- no extra dependency. Pinned: relay.py's ntlmrelayx argv (the -t URI
# schemes and the per-scenario flags) is verified against impacket 0.13.x. The build-time check
# imports the library and asserts the script is present; it never runs the tool.
# The trailing loop gives EVERY impacket example a PATH wrapper of the same kind, so that a bare
# name (getST.py, rbcd.py, dacledit.py, ticketer.py, raiseChild.py, ...) always means the example
# from THIS venv. It used to name six examples and miss two the harness invokes (ticketer.py,
# raiseChild.py), which resolved only because bloodhound-ce had installed its own impacket into the
# core's site-packages. remote_exec calls the examples by their full /opt/impacket path and needs
# no wrapper. The build fails if one the harness invokes by name is missing.
RUN python3 -m venv /opt/impacket \
    && /opt/impacket/bin/pip install --no-cache-dir impacket==0.13.1 \
    && test -f /opt/impacket/bin/ntlmrelayx.py \
    && printf '#!/bin/sh\nexec /opt/impacket/bin/python /opt/impacket/bin/ntlmrelayx.py "$@"\n' > /usr/local/bin/ntlmrelayx.py \
    && chmod +x /usr/local/bin/ntlmrelayx.py \
    && /opt/impacket/bin/python -c "import impacket" \
    && for script in /opt/impacket/bin/*.py; do \
         name=$(basename "$script"); \
         printf '#!/bin/sh\nexec /opt/impacket/bin/python /opt/impacket/bin/%s "$@"\n' "$name" > /usr/local/bin/"$name"; \
         chmod +x /usr/local/bin/"$name"; \
       done \
    && for name in getST.py rbcd.py findDelegation.py dacledit.py owneredit.py changepasswd.py \
                    ticketer.py raiseChild.py ntlmrelayx.py; do \
         test -x "/usr/local/bin/$name" || { echo "no wrapper for impacket example: $name" >&2; exit 1; }; \
       done
# krbrelayx (dirkjanm): plain scripts over impacket for Kerberos relaying, SPN edits over LDAP and
# AD-integrated DNS records. Not on PyPI, so the archive of one commit is unpacked (pinned by that
# commit and by the digest of the archive) and each script the harness calls gets a PATH wrapper that
# runs it on the impacket venv's python. Its two dependencies that impacket does not bring are
# installed into that venv. renameMachine.py is NOT in krbrelayx nor in impacket 0.13.1: it exists
# only as the unmerged impacket PR that adds it (the noPac chain's rename step, as the GOAD author's
# own walkthrough runs it), so that one file is taken from the PR's head commit, by digest.
# The build-time checks print each script's help (exit 0 or the build fails); none runs an attack.
# None of the three is wired into the harness yet (no tool calls them): the Kerberos relay to ADCS, an AD DNS record and unconstrained-delegation capture on the attacker side are the uses, each a tool of its own once this is in the image.
RUN /opt/impacket/bin/pip install --no-cache-dir dnspython==2.9.2 ldap3-ad-auth==0.1.1
ADD --checksum=sha256:d4510053ffdb706d14fd524c223d0a8a894a783ac6132918e6a99fe9d9479de3 \
    https://codeload.github.com/dirkjanm/krbrelayx/tar.gz/dd2294331affb46e1dfb5bd761b59fcfec8d5714 /tmp/krbrelayx.tar.gz
RUN mkdir -p /opt/krbrelayx \
    && tar xzf /tmp/krbrelayx.tar.gz -C /opt/krbrelayx --strip-components=1 \
    && rm /tmp/krbrelayx.tar.gz
ADD --checksum=sha256:7bb334bd96f5308b8ae4f88260618cd39c9bdb888408b925ec85587511ddbf26 \
    https://raw.githubusercontent.com/fortra/impacket/0c74df065eeffde8c24edb56e880ab49c82530b7/examples/renameMachine.py \
    /opt/krbrelayx/renameMachine.py
RUN for name in addspn.py dnstool.py krbrelayx.py renameMachine.py; do \
         printf '#!/bin/sh\nexec /opt/impacket/bin/python /opt/krbrelayx/%s "$@"\n' "$name" > /usr/local/bin/"$name"; \
         chmod +x /usr/local/bin/"$name"; \
       done \
    && test -f /opt/krbrelayx/lib/clients/ldaprelayclient.py \
    && for name in addspn.py dnstool.py krbrelayx.py renameMachine.py; do \
         "$name" --help >/dev/null || { echo "krbrelayx script does not answer --help: $name" >&2; exit 1; }; \
       done
# mitm6 (dirkjanm): DHCPv6 / Router Advertisement poisoning and the WPAD DNS answers that make
# victims authenticate to the relay listener beside it. Isolated venv, pinned release, a PATH
# wrapper; the build asks it for its help (it imports scapy, twisted and netifaces, which is what
# the check is for) and runs nothing against a network.
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev python3-dev \
    && python3 -m venv /opt/mitm6 \
    && /opt/mitm6/bin/pip install --no-cache-dir mitm6==0.3.0 \
    && apt-get purge -y --auto-remove gcc libc6-dev python3-dev \
    && rm -rf /var/lib/apt/lists/* \
    && printf '#!/bin/sh\nexec /opt/mitm6/bin/python /opt/mitm6/bin/mitm6 "$@"\n' > /usr/local/bin/mitm6 \
    && chmod +x /usr/local/bin/mitm6 \
    && mitm6 --help >/dev/null
# adidnsdump (dirkjanm): a domain's DNS records read over LDAP by any authenticated user. It is the
# lab author's own step for the records (NetExec's enum_dns needs an administrator login there and
# reads over WMI). One file over impacket, ldap3 and ldap3-ad-auth, which the venv above has.
# pyGPOAbuse (Hackndo): GPO abuse from Linux. The Hacker Recipes names it for that and marks
# GPOwned "buggy, not to use in production"; the owner left the choice to this harness on
# 2026-12-10 and approved dirkjanm's tool the same day. It writes an immediate scheduled task into
# a GPO over SYSVOL and bumps the GPO's version; --cleanup removes the task and rolls the version
# back. Its one dependency impacket does not bring (msldap) goes into the same venv, installed
# with --no-deps for the tool itself so that impacket's own pins are not touched.
# Both are taken from one commit of each repository, by digest. The build-time checks print each
# tool's help and then make sure the venv still imports impacket and its examples still answer:
# none of it runs an attack. tools/dnsrecords.py and tools/gpoabuse.py's argv are checked against
# these by tests/test_tool_usage.py.
ADD --checksum=sha256:21fb9e010e8f773fac0f95b710f322b1f4882f5957c96cffc6a9beed03ec1db6 \
    https://codeload.github.com/dirkjanm/adidnsdump/tar.gz/c6bff9a9cc14761eb9ce8e68fa032df0bec05213 /tmp/adidnsdump.tar.gz
ADD --checksum=sha256:0a113819ad2ac21bd25e13289e83d28190dbd2e47ad4f49faf3e610ca73b4c8a \
    https://codeload.github.com/Hackndo/pyGPOAbuse/tar.gz/c18e1de919ed465f6b55104d596f7eabba6b9668 /tmp/pygpoabuse.tar.gz
RUN mkdir -p /opt/adidnsdump /opt/pygpoabuse \
    && tar xzf /tmp/adidnsdump.tar.gz -C /opt/adidnsdump --strip-components=1 \
    && tar xzf /tmp/pygpoabuse.tar.gz -C /opt/pygpoabuse --strip-components=1 \
    && rm /tmp/adidnsdump.tar.gz /tmp/pygpoabuse.tar.gz \
    && /opt/impacket/bin/pip install --no-cache-dir msldap==0.5.15 \
    && /opt/impacket/bin/pip install --no-cache-dir --no-deps /opt/pygpoabuse \
    && printf '#!/bin/sh\nexec /opt/impacket/bin/python /opt/adidnsdump/adidnsdump/dnsdump.py "$@"\n' > /usr/local/bin/adidnsdump.py \
    && printf '#!/bin/sh\nexec /opt/impacket/bin/python /opt/impacket/bin/pygpoabuse "$@"\n' > /usr/local/bin/pygpoabuse \
    && chmod +x /usr/local/bin/adidnsdump.py /usr/local/bin/pygpoabuse \
    && test -f /opt/adidnsdump/adidnsdump/dnsdump.py \
    && test -f /opt/pygpoabuse/pygpoabuse/gpo.py \
    && adidnsdump.py --help >/dev/null \
    && pygpoabuse --help >/dev/null \
    && /opt/impacket/bin/python -c "import impacket, ldap3, msldap" \
    && for name in ntlmrelayx.py getST.py ticketer.py secretsdump.py; do \
         "$name" --help >/dev/null || { echo "impacket example does not answer --help any more: $name" >&2; exit 1; }; \
       done

# Responder is in the image (lgandx/Responder): the LLMNR/NBT-NS/mDNS poisoner and its
# authentication-capture servers, run as a listener session (tools/responder.py, playbooks/
# relay_session.py). Not on PyPI under its own name ("responder" is taken there), so the archive of
# one commit is unpacked, pinned by that commit and by the digest of the archive. Its extra tools
# (tools/: MultiRelay, the ICMP redirect, the SQL and SMB fingerers) are not taken: the harness calls
# Responder.py alone, and none of those is wired. A venv of its own, because utils.py exits at import
# without netifaces and aioquic, whatever the configuration says; netifaces publishes no wheel for
# this platform, so it is compiled and the compiler is removed again. pyasn1 is here at the version
# impacket's venv pins, for the RDP server. The HTTPS server's certificate and key are not in the
# archive (upstream generates them and keeps them out of its repository): the tool's own script
# makes them at build, a self-signed pair with no name in it. The build-time check prints the
# tool's help from another directory (nothing else is written under /opt/responder); none runs an
# attack.
# A session copies the tree into its own workspace and rewrites the copy's configuration: who it may
# answer is never a file of the image's. tools/responder.py's command line and configuration are
# held to the tool's own files by tests/test_responder.py, and its options to the manifest by USES.
ADD --checksum=sha256:df06ec0fbe922f0d4d9b80dd8b7a2d2a3bd3c9eb930ac67450846bfc46b15d39 \
    https://codeload.github.com/lgandx/Responder/tar.gz/424fbe53d6a61824e3c7685fe5f69668721b821e /tmp/responder.tar.gz
RUN mkdir -p /opt/responder \
    && tar xzf /tmp/responder.tar.gz -C /opt/responder --strip-components=1 \
    && rm /tmp/responder.tar.gz \
    && rm -rf /opt/responder/tools /opt/responder/logs /opt/responder/macOS_Launcher.sh \
    && python3 -m venv /opt/responder-venv \
    && /opt/responder-venv/bin/pip install --no-cache-dir aioquic==1.9.3 pyasn1==0.6.5 \
    && apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev \
    && /opt/responder-venv/bin/pip install --no-cache-dir netifaces==0.11.0 \
    && apt-get purge -y --auto-remove gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/* \
    && cd /opt/responder \
    && bash certs/gen-self-signed-cert.sh \
    && cd /tmp \
    && /opt/responder-venv/bin/python /opt/responder/Responder.py --help >/dev/null \
    && /opt/responder-venv/bin/python -c "import netifaces, aioquic, pyasn1" \
    && test -f /opt/responder/Responder.conf \
    && test -s /opt/responder/certs/responder.crt \
    && test -s /opt/responder/certs/responder.key

# The remote SharpHound collector (sharphound.py execs `bloodhound-ce-python`): BloodHound CE's
# Python ingestor, the format GOAD and BloodHound CE read. In a venv of its own, like the others:
# it depends on impacket and pycryptodome, and installed into the core's site-packages (as it once
# was here) it put a SECOND impacket next to the isolated one and its example scripts on PATH,
# running on the core's own python. A PATH wrapper runs the venv's script explicitly.
# Pinned: the argv in sharphound.py is verified against this release's CLI.
RUN python3 -m venv /opt/bloodhound \
    && /opt/bloodhound/bin/pip install --no-cache-dir bloodhound-ce==1.9.1 \
    && test -f /opt/bloodhound/bin/bloodhound-ce-python \
    && printf '#!/bin/sh\nexec /opt/bloodhound/bin/bloodhound-ce-python "$@"\n' > /usr/local/bin/bloodhound-ce-python \
    && chmod +x /usr/local/bin/bloodhound-ce-python \
    && /opt/bloodhound/bin/python -c "import bloodhound"
# hashcat, for the crack tool (tools/cracker.py). Debian's package, with PoCL as the OpenCL and the
# ICD loader that the package only recommends: without the loader hashcat stops at "No OpenCL
# installation found". It runs on the processor. The wordlist is rockyou.txt, pinned by digest: the
# file that brannondorsey/naive-hashcat's release page hosts (139,921,497 bytes, 14,344,391 lines).
# The last layer is the image's proof that cracking works here: it runs two tiny dictionary attacks
# and fails the build unless each outfile holds exactly the line hashcat should write
# (`hash:plain`, the format the crack tool reads). It also fails if a rule set the tool can name is
# missing from the package. The options the tool passes are checked against `hashcat --help` by
# tests/test_tool_usage.py. Verified against hashcat 6.2.6: --outfile-format 2 alone writes the
# password without the hash, and errors go to the standard output.
RUN apt-get update \
    && apt-get install -y --no-install-recommends hashcat pocl-opencl-icd ocl-icd-libopencl1 \
    && rm -rf /var/lib/apt/lists/*
ADD --checksum=sha256:6dfa76aa0e02303994fd1062d0ac983f0b69ece5474d85a5bba36362e19c1076 \
    https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt /opt/wordlists/rockyou.txt
RUN printf '8846f7eaee8fb117ad06bdd830b7586c\n' > /tmp/th-hash \
    && printf 'not-it\npassword\n' > /tmp/th-words \
    && hashcat -m 1000 -a 0 --potfile-disable --restore-disable --logfile-disable --quiet \
           --outfile-format 1,2 -o /tmp/th-out /tmp/th-hash /tmp/th-words \
    && grep -qx '8846f7eaee8fb117ad06bdd830b7586c:password' /tmp/th-out \
    && rm -f /tmp/th-out \
    && printf '32ed87bdb5fdc5e9cba88547376818d4\n' > /tmp/th-hash \
    && hashcat -m 1000 -a 0 --potfile-disable --restore-disable --logfile-disable --quiet \
           --outfile-format 1,2 -l 1000 -o /tmp/th-out /tmp/th-hash /opt/wordlists/rockyou.txt \
    && grep -qx '32ed87bdb5fdc5e9cba88547376818d4:123456' /tmp/th-out \
    && rm -f /tmp/th-hash /tmp/th-words /tmp/th-out \
    && for rule in best64 toggles1 toggles2 toggles3 toggles4 toggles5 leetspeak T0XlC dive rockyou-30000; do \
         test -f "/usr/share/hashcat/rules/$rule.rule" || { echo "hashcat rules missing: $rule" >&2; exit 1; }; \
       done

# ligolo-ng proxy (nicocha30/ligolo-ng v0.9.3): the tunnel server of a governed pivot, run inside
# `gate` as an unprivileged uid with no effective capability (tools: pivot_gate.py) on a TUN the
# gate made (`pivot0`), with web.enabled=false and `-laddr` bound strictly to the egress address.
# Pinned by SHA-256 digest; the build-time check prints its version only. The agent that calls it
# is NOT in this image: the operator places it on the jump host (DISCUSSION_PIVOTING.md).
ADD --checksum=sha256:751ba2694dc001ad4c3ea5fba8445cb5c5cc54638f592cf7d073d6aefa8a2a9a \
    https://github.com/nicocha30/ligolo-ng/releases/download/v0.9.3/ligolo-ng_proxy_0.9.3_linux_amd64.tar.gz /tmp/ligolo-proxy.tar.gz
RUN mkdir -p /tmp/ligolo-extract \
    && tar xzf /tmp/ligolo-proxy.tar.gz -C /tmp/ligolo-extract \
    && install -m 0755 /tmp/ligolo-extract/proxy /usr/local/bin/ligolo-proxy \
    && rm -rf /tmp/ligolo-extract /tmp/ligolo-proxy.tar.gz \
    && /usr/local/bin/ligolo-proxy -version

# The SSH end of an `ssh_tun` pivot is OpenSSH (openssh-client, with the other packages of the
# tools stage) and this harness's own TUN stack (core/src/turboharness/pivot_tun.py), both run by
# the `pivot-ssh` container (core/src/turboharness/pivot_ssh.py). No tun2socks: it was tried
# first, and through it every port of every host read "open" (pivot_tun.py says why).
RUN ssh -V

# Assistant egress gate: slim firewall-only stage (nftables + iproute2, no offensive tools).
FROM base AS assistant-gate
RUN apt-get update \
    && apt-get install -y --no-install-recommends nftables iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/corvus-assistant-gate \
    && chown 0:10001 /run/corvus-assistant-gate \
    && chmod 2750 /run/corvus-assistant-gate
CMD ["python", "-m", "turboharness", "assistant-gate"]

# Runner: the only image that carries tools and sits on a target network. The egress gate is built
# from this same target (compose.yaml).
FROM tools AS runner
# Reuse the locked /app venv built in `base` instead of re-running uv sync or shipping uv.
COPY --from=base /app /app
ENV PATH="/app/.venv/bin:$PATH"
# CORVUS's own share classifier (core/src/turboharness/shareclass.py) is what the snaffle plan runs
# (tools/snaffle.py names /opt/impacket/bin/python and this copy of the package's source): the
# standard library and impacket, reading Snaffler's default rule set from the package
# (core/src/turboharness/rules/snaffler: GPL-3.0 data, with its licence and a NOTICE). The
# build-time checks load the rule set through the installed package, on each of the two pythons
# it runs under (all 88 rules, the two PostMatch and the certificate rule included), see that
# impacket's python has the library the certificate rule reads with, print the help from another
# directory, refuse the Kerberos logins that are badly formed with the reason and exit 2 (before
# anything is asked of any host), and see that the NFS client imports there with the procedure
# numbers the protocol gives and its URL read: nothing is run against anything.
RUN cd /tmp \
    && python -c "from turboharness.shareclass import RuleSet; print(len(RuleSet.load().all))" | grep -qx 88 \
    && PYTHONPATH=/app/src /opt/impacket/bin/python -c "from turboharness.shareclass import cert_reasons; assert cert_reasons(b'not a certificate', 'x.pfx') == ['HasPassword', 'LookNearbyFor.txtFiles']" \
    && PYTHONPATH=/app/src /opt/impacket/bin/python -c "import turboharness.nfsv3 as n; assert (n.NFSPROC3_LOOKUP, n.NFSPROC3_READDIRPLUS) == (3, 17); assert n.ALLOWED == {100000: {3: {3}, 2: {3}}, 100005: {3: {1, 3, 5}}, 100003: {3: {1, 3, 6, 16, 17}}}; import turboharness.shareclass as s; assert s.parse_nfs_url('nfs://10.0.0.5/?privport=1&uid=0&gid=0')['nfs'] == {'uid': 0, 'gid': 0, 'gids': [], 'privport': True}" \
    && /opt/impacket/bin/python /app/src/turboharness/shareclass.py --dc 10.0.0.1 'nfs://10.0.0.5/' 10.0.0.5 2>&1 \
       | grep -q "an NFS URL has no login" \
    && /opt/impacket/bin/python /app/src/turboharness/shareclass.py --help >/dev/null \
    && /opt/impacket/bin/python /app/src/turboharness/shareclass.py 'smb2+kerberos+password://a:b@10.0.0.5' 10.0.0.5 2>&1 \
       | grep -q "names the account's domain" \
    && /opt/impacket/bin/python /app/src/turboharness/shareclass.py 'smb2+kerberos+ccache://CORP\u@10.0.0.5' 10.0.0.5 2>&1 \
       | grep -q "needs --dc" \
    && /opt/impacket/bin/python /app/src/turboharness/shareclass.py --dc 10.0.0.1 'smb2+kerberos+aes256://CORP\u:cd@10.0.0.5' 10.0.0.5 2>&1 \
       | grep -q "AES256 key is 64 hex" \
    && /opt/impacket/bin/python /app/src/turboharness/shareclass.py --dc 10.0.0.1 'smb2+kerberos+aes256://CORP\u:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd@10.0.0.5' 10.0.0.5 2>&1 \
       | grep -q "needs each host's DNS name" \
    && /opt/impacket/bin/python /app/src/turboharness/shareclass.py --dc dc01.corp.example --hostnames 10.0.0.5=fs01.corp.example \
       'smb2+kerberos+aes128://CORP\u:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd@10.0.0.5' 10.0.0.5 2>&1 | grep -q "is not one" \
    && /opt/impacket/bin/python /app/src/turboharness/shareclass.py --dc 10.0.0.1 'smb2+ntlm-password://CORP\u:p@10.0.0.5' 10.0.0.5 2>&1 \
       | grep -q "go with a Kerberos login only" \
    && PYTHONPATH=/app/src /opt/impacket/bin/python -c "from turboharness.shareclass import parse_url, kerberos_arguments; assert kerberos_arguments({**parse_url('smb2+kerberos+ccache://CORP' + chr(92) + 'u@10.0.0.5'), 'dc': '10.0.0.1'}) == {'password': '', 'kdcHost': '10.0.0.1', 'useCache': True}" \
    && PYTHONPATH=/app/src /opt/impacket/bin/python -c "import turboharness.shareclass as s; assert s.user_names(['svc_web', 'adm', 'svc_web', 'x']) == ['svc_web']; assert s.user_patterns(['svc_web'], 6) == ['(| |' + chr(39) + '|\")(?:svc_web)(| |' + chr(39) + '|\")']; assert (s.KEEP_LIMIT, s.KEEP_COUNT) == (0, 20); r = s.RuleSet.load().with_users(['svc_web']); assert r.added and r.added[0].name == 'KeepDomainUserNames' and r.added[0].matches('as CORP' + chr(92) + 'svc_web here') and not r.added[0].matches('the adm account')" \
    && python -c "from turboharness.tools.snaffle import KEEP_FILES, KEEP_FILES_MAX; import turboharness.tools.snaffle as s; assert (KEEP_FILES, KEEP_FILES_MAX) == (20, 50) and not hasattr(s, 'KEEP_BYTES'); import turboharness.tools.pullfile as p; assert p.MAX_FILES == 50 and p.ACTION_CLASS == s.ACTION_CLASS" \
    && /opt/impacket/bin/python /app/src/turboharness/pullfile.py --help | grep -q -- "--hold" \
    && /opt/impacket/bin/python /app/src/turboharness/shareclass.py --help | grep -q -- "--keep-count" \
    && /opt/impacket/bin/python /app/src/turboharness/shareclass.py --help | grep -q -- "--dry-run" \
    && /opt/impacket/bin/python /app/src/turboharness/shareclass.py --help | grep -q -- "--filelist" \
    && /opt/impacket/bin/python /app/src/turboharness/shareclass.py --dry-run -m /tmp/k 'smb2+ntlm-password://a:b@10.0.0.5' 10.0.0.5 2>&1 | grep -q "dry-run opens no file" \
    && PYTHONPATH=/app/src /opt/impacket/bin/python -c "import pathlib, tomllib; import turboharness.shareclass as s; assert s.RULE_ACTIONS == ('Discard', 'Snaffle', 'Relay', 'CheckForKeys'); files = [(p.name, p.read_text()) for p in sorted(s.RULES_DIR.rglob('*.toml')) if tomllib.loads(p.read_text()).get('ClassifierRules') and p.name != 'KeepS3UriPrefixInCode.toml']; assert len(s.read_rule_files(files)) == 87" \
    && PYTHONPATH=/app/src /opt/impacket/bin/python -c "import turboharness.shareclass as s; assert s.TIMEOUT == 30 and s.FILELIST_MAX == 1000000; o = s.Options(dry_run=True, filelist=True); assert o.dry_run and o.filelist and o.listed == 0" \
    && python -c "from turboharness.tools import snaffle; from turboharness.shareclass import TIMEOUT; assert snaffle.TIMEOUT_S == TIMEOUT == 30 and snaffle.LISTING_ROWS == 1000; assert (snaffle.TIMEOUT_MIN, snaffle.TIMEOUT_MAX) == (5, 600)"
# The mount point of the pivot-ssh control volume, owned by the uid that service runs as: a new
# named volume takes the ownership of the directory the image has there (the service cannot make
# the socket in a directory root owns, and it holds no capability to take one).
# ... and the account of that uid: OpenSSH refuses to run as a uid that has no passwd entry
# ("No user exists for uid"), seen in the pivot lab.
RUN mkdir -p /run/corvus-pivot /run/corvus-gate \
    && useradd --system --uid 65533 --no-create-home --home-dir /run/corvus-pivot --shell /usr/sbin/nologin pivot-ssh \
    && chown 65533:65533 /run/corvus-pivot && chmod 755 /run/corvus-pivot \
    && chown 0:10001 /run/corvus-gate && chmod 2750 /run/corvus-gate
# The askpass program of an SSH pivot: what ssh runs to be given its password. It holds none -- it
# prints the process's own TH_PW -- so it is a file of the image and no secret ever is. (It cannot
# live in /dev/shm beside the key: Docker mounts that noexec, and ssh reported
# "ssh_askpass: exec(...): Permission denied" in the pivot lab.)
RUN printf '#!/bin/sh\n# TurboHarness pivot-ssh: the password ssh asks for, from this process environment.\nprintf %%s "$TH_PW"\n' \
        > /usr/libexec/th-askpass \
    && chmod 755 /usr/libexec/th-askpass \
    && TH_PW=check /usr/libexec/th-askpass | grep -qx check
CMD ["python", "-m", "turboharness", "runner"]
