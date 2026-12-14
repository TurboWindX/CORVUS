<p align="center">
  <img src="assets/corvus.png" alt="CORVUS" width="520" />
</p>

<h1 align="center">CORVUS</h1>

<p align="center">
  <strong>Governed autonomous offensive security for internal networks.</strong><br/>
  Flies where you send it. Comes home with shiny things.
</p>

<p align="center">
  <a href="https://github.com/TurboWindX/CORVUS/actions/workflows/ci.yml"><img src="https://github.com/TurboWindX/CORVUS/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-8b0000" alt="License: AGPL-3.0" /></a>
  <img src="https://img.shields.io/badge/python-3.12%2B-1a1a1a" alt="Python 3.12+" />
  <img src="https://img.shields.io/badge/stack-Docker%20Compose-1a1a1a" alt="Docker Compose" />
</p>

<p align="center">
  <a href="#why-corvus">Why</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#where-corvus-is-not-the-right-tool">Trade-offs</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#enforced-controls">Controls</a> ·
  <a href="#known-gaps">Known gaps</a> ·
  <a href="#development">Development</a>
</p>

> **Authorized use only.** CORVUS is built strictly for authorized internal security assessments, red-team operations, and private lab ranges. You are solely responsible for obtaining written authorization before targeting any system.

CORVUS is an operator console and control plane for running an AI assistant on authorized internal network and Active Directory assessments. The assistant plans; it does not execute. Everything it proposes is a typed request that CORVUS checks against the engagement's scope, the operator's approval (or a signed, bounded mandate), and a fail-closed network lock. Those checks live in code, outside the model.

The design premise is simple: **the language model is an untrusted component.** It has no shell, cannot approve its own plans, cannot widen its own scope, and cannot record a finding that the raw tool output does not support.

## Why CORVUS

Most agentic pentest frameworks give a model a shell and rely on prompt instructions to keep it safe. That works on a throwaway CTF box. It breaks down on a real engagement with Rules of Engagement, VPN tunnels, and a client who expects proof. The question CORVUS is built around is not *what can an autonomous agent do*, but *what can an organization safely authorize one to do*.

### 1. Governance by design

Authorization is enforced independently of the model.

- **No shell, no invented flags.** The assistant runs with `--tools ""` (no bash, file-write, or web tools) and can only propose typed MCP plans validated against strict allowlists.
- **Typed playbooks with action classes.** Each playbook declares an action class (`active_safe`, `auth_traverse`, `intrusive`) that scope policy and the autonomy ceiling are evaluated against, so "read-only" and "state-changing" are properties of the request, not of the model's intentions.
- **Target text is data.** Untrusted hostnames and banners arrive inside per-response `<<data:ID>>` nonce markers to defend against prompt injection.

### 2. Fail-closed engagement networking

Network boundaries are enforceable infrastructure, not a deployment detail.

- **`gate` + `runner` split.** `gate` owns `nftables` (default-drop) and the WireGuard/OpenVPN chain. `runner` executes tools with zero `NET_ADMIN` and verifies routing before and after every job.
- **Tunnel drops kill traffic.** If the locked adapter or tunnel goes down, traffic dies instead of leaking onto your LAN or an out-of-scope subnet.
- **VPN lifecycle in the GUI.** Upload or paste a WireGuard or OpenVPN profile per engagement and `gate` reloads the tunnel and firewall live.

### 3. Accountable autonomy

Human-in-the-loop by default, bounded autonomy when you opt in.

- **Levels L0–L3.** Every plan requires operator-passphrase approval unless it is covered by a signed mandate.
- **Mandates are bounded.** Targets, playbooks, pace, budget, and expiry are all part of what the operator signs. Token, turn, and USD caps pause unattended work once reached.
- **Instant kill switch.** Denies every policy evaluation, tears down live NTLM relay listeners, revokes mandates and active worker leases, cancels plans, and stops running tools, murders, and assistant turns.

### 4. Verifiable evidence

Findings have to be supported by recorded observations.

- **No hallucinated findings.** A finding is refused unless every evidence quote matches verbatim in a completed step's raw output, on an asset that was actually discovered.
- **Honest coverage.** Coverage gaps and left-open changes are computed deterministically, not summarized by the model.
- **Confirmed versus possible.** CISA KEV / FIRST EPSS matches are labeled `Exact version` or `Product only · verify patch`, so an advisory match is never presented as a confirmed vulnerability.
- **Tamper-evident log.** Everything lands in a hash-chained `evidence.jsonl` you can verify in the GUI.

### 5. Built for internal engagements

Designed around enterprise networks rather than web applications.

- **Live topology, directory, and exploration memory.** A live host/service graph (`Compact | Key | All`), SharpHound ingestion with read-only escalation paths, and an **Exploration & Dead-End ledger** (`corvus.db`) so fresh sessions never repeat closed paths.
- **Full internal & AD playbook surface (zero shell).** Typed, schema-validated playbooks cover host/service discovery, SharpHound collection, Kerberoasting, spraying, SMB spidering and file reads, ADCS (ESC1–ESC16 read and AD-write with revert tracking), NTLM relay + coercion, DCSync, DPAPI, LSASS, Kerberos ticket forging, child-to-forest trust abuse, noPac/Zerologon checks, and integrated Hashcat cracking.
- **Engagement-grade secret hygiene.** Credentials in the Depot are AES-256-GCM encrypted at rest and never logged; provider keys are write-only.
- **Cleanup tracking.** Changes that need reverting stay on the **Left open** page until their inverse has run.
- **Works where the client is.** Offline KEV bundle import for air-gapped networks, and nine LLM routes: Claude subscription (browser OAuth), Claude API, AWS Bedrock, GLM, Gemini, OpenRouter, Ollama, LM Studio, or any custom Anthropic-compatible endpoint.

## Screenshots

### Workspace — Live Topology, Mission & Inline Approvals
![CORVUS Workspace](assets/screenshot-workspace.png)

### Multi-Thread Chat & Murder of Crows
![CORVUS Multi-Thread Chat and Murder of Crows](assets/screenshot-chat.png)

### Dual-Role LLM Configuration (Raven + Murder of Crows)
![CORVUS Assistant and Murder of Crows Worker Role](assets/screenshot-assistant.png)

## Where CORVUS is not the right tool

CORVUS trades flexibility for predictable behavior. That is the wrong trade for some work:

- **Web application testing.** There is no browser automation and no intercepting HTTP proxy. Internal web apps are currently seen only through service banners.
- **Open-ended exploration.** With no shell, the assistant can only do what a typed playbook covers. Anything else has to go through a playbook's `render` mode, where the operator runs the step externally and uploads the output.
- **Maturity.** This is a young project. The controls described below are implemented and covered by the test suite, but they have not been independently audited. Read [Known gaps](#known-gaps) before relying on it.

## Quick start

Requires Docker (Docker Desktop on Windows, or Docker Engine on Linux).

```sh
git clone https://github.com/TurboWindX/CORVUS.git
cd CORVUS

# Standard stack (configure your lab/engagement in the Scope & VPN tab):
docker compose up --build -d

# Or include 3 throwaway local lab targets:
docker compose --profile lab up --build -d
```

Grab the one-time setup token printed on first boot (this prevents another local process on the host from claiming the console before you set your passphrase):

```powershell
# PowerShell
docker compose logs core | Select-String "setup token"
```

```sh
# bash / zsh
docker compose logs core | grep "setup token"
```

Open **http://127.0.0.1:8787** (published on loopback only). First run asks for the setup token and an operator passphrase of your choice (12+ characters). That passphrase unlocks the depot and approves plans; it is stored as a scrypt hash, sessions live in memory, and nothing that grants approval is written to disk or logs.

### First-run flow in the GUI

1. **Workspace** — the live host/service graph in the middle, the assistant console underneath, the **Mission** panel (or clicked node details) on the right, and grouped reference pages behind the collapsible left rail (`Ctrl+B`):
   - **Chat:** full-page assistant view with saved threads, `@` mentions of hosts, plans, advisories and findings, and stateless side questions
   - **Operate:** Plans · Relay · Left open
   - **Intel & Loot:** Paths · Depot · Cracking
   - **Audit:** Coverage · Advisories · Findings · Evidence
   - **Footer:** Scope · Assistant · Network · Autonomy
2. **Scope & VPN (`Scope` tab or header engagement switcher)** — create, switch, archive/reset, or delete engagements directly in the GUI. Edit in-scope/excluded CIDRs and domains, pick a detected egress adapter, or upload/paste WireGuard (`.conf`) and OpenVPN (`.ovpn`/`.auth`) profiles and click **Use & Start** to persist the VPN chain and reload `gate` live.
3. **Assistant (`Assistant` tab)** — configure your LLM provider with zero terminal commands:
   - Click **Sign in with Claude** for your Claude subscription, or **OpenAI Codex (ChatGPT Subscription)** for browser device-code sign-in with ChatGPT Plus/Pro (credentials persist in the `th-assistant` volume).
   - Or **Google Antigravity (Subscription)**: click **Sign in with Google**, open the link, and paste the authorization code back. CORVUS runs the official Antigravity CLI (`agy`) headless with the CORVUS tools and none of its own (see [Known gaps](#known-gaps)).
   - Or configure **OpenAI API**, **Claude API**, **AWS Bedrock**, **GLM (z.ai)**, **Gemini**, **OpenRouter**, **Ollama**, **LM Studio**, or any custom OpenAI/Anthropic-compatible endpoint, test connectivity, and switch active provider/model from the header chip in the console.
   - Optionally pick a second, cheaper provider and model for the parallel workers, with their own limits (see [Raven and crows](#raven-and-crows)).
4. **Graph & Mission** — start a scan from the Mission panel or ask the assistant in the console, then click **Approve**. While a scan runs, hosts appear part by part and open ports stream in live. Use the top-right **`Compact | Key | All`** toolbar toggle to keep large Windows ranges readable:
   - **Compact (default):** shows high-signal service pills inside each host card with per-host expand/collapse (`N ports ▸`). Services with attached findings always remain visible.
   - **Key:** shows notable service nodes and folds dynamic/ephemeral RPC ports (`49152+`) into one clickable summary node per host.
   - **All:** full expanded port graph.
5. **Advisories (`Advisories` tab)** — sync the local **CISA KEV** and **FIRST EPSS** feeds (or import an offline JSON bundle on air-gapped networks) to match discovered products and versions with explicit **`Exact version`** vs. **`Product only · verify patch`** confidence labels and per-engagement patch triage. Top matches also appear inline when clicking any host or service node on the graph.

With **"proposes on its own"** ticked (the default), the harness asks the assistant to brief you when an engagement opens and after each finished plan. Those nudges use fixed program wording, appear labeled in the console, are logged as `assistant_nudge`, run only after operator login, stop immediately under the kill switch, and are rate-limited. Plans still wait for operator approval unless covered by a signed mandate (see **Autonomy**).

### Day-to-day operations

| Task | How |
|---|---|
| Stop the stack | `docker compose down` (or `docker compose --profile lab down`; add `-v` to wipe volumes) |
| Use a local Claude Code terminal instead of the console | `cd operator && claude` — uses `operator/.mcp.json` and the guard hook in `operator/.claude/hooks/guard.py`. Develop CORVUS itself from the repository root. |
| Reset a forgotten passphrase | `docker compose exec core rm /data/operator.auth`, restart `core`, and a new setup token is printed. The loot depot key is wrapped by the old passphrase, so old depot values cannot be recovered and the **Depot** tab offers a clean wipe. |

## Architecture

| Component | Role |
|---|---|
| `core` | API and MCP server, scope policy, plan state machine, engagement state, evidence log. Serves the GUI. |
| `assistant-gate` | Dedicated `nftables` default-drop egress firewall owning `assistant`'s network namespace: allows only `core:8787` (MCP), DNS/HTTPS (443) to public endpoints (blocking private/metadata/target subnets), and optional host local LLM ports. |
| `assistant` | Isolated container running Claude Code + AUGUR runtime inside `assistant-gate`'s namespace (`cap_drop: [ALL]`, no `NET_ADMIN`). MCP tools only: no shell, no file or web tools. |
| `gate` | Owns the network namespace, the `nftables` default-drop ruleset, and the WireGuard/OpenVPN chain. |
| `runner` | Executes typed tool jobs inside `gate`'s namespace (shown as the **Nest** on the graph). No `NET_ADMIN`; verifies the route around every job. |
| `gui` | React + TypeScript console: graph, plans, approvals, scope, advisories, findings, evidence. |

### Governed execution loop

```mermaid
sequenceDiagram
    autonumber
    participant OP as Operator / Proposer
    participant AI as Assistant (MCP-only)
    participant CORE as Core (Policy + MCP)
    participant GR as Gate + Runner (VPN / nftables)
    participant DB as SQLite WAL + Evidence Log

    OP-->>AI: Prompt or fixed-wording nudge (blocked if kill switch or budget cap hit)
    AI->>CORE: Read state (resume_brief, coverage, exploration_summary, procedure, intel_matches)
    CORE-->>DB: Log assistant_tool trace (tool name + allowlisted registry key)
    AI->>CORE: Propose typed MCP plan (zero shell, Pydantic allowlist)
    Note over CORE: Scope split (allow / ask / deny) + Operator approval or signed L2/L3 mandate
    CORE->>GR: Dispatch typed job over internal control network (runtime-only credentials)
    Note over GR: Gate holds nftables default-drop + WireGuard/OpenVPN chain, Runner has no NET_ADMIN
    GR-->>CORE: Raw tool artifact + structured result (verified route before & after)
    CORE->>DB: Persist hosts, plans & dead ends in corvus.db (WAL) + hash-chained evidence.jsonl
    DB-->>OP: Plan finished - re-evaluate campaign phase, budget & KEV/EPSS advisories
    OP-->>AI: Closed-loop nudge with nonce-framed summaries (stops on objective or budget cap)
```

### Dual-graph and verifiable evidence model

```mermaid
flowchart LR
    subgraph EXP["Exploration Graph (corvus.db · attempt & dead-end memory)"]
        direction LR
        SCOPE["Scope & Mandate"] --> ATT["Plan / Attempt"]
        ATT -->|"yields"| FACT["Verified Fact / Artifact"]
        ATT -->|"patched / empty / 2x fail"| DEAD["Dead End (ruled out)"]
        FACT -->|"verbatim quote check"| FIND["Finding (evidence-bound)"]
    end

    subgraph ASSET["Asset & Directory Graph (live source of truth)"]
        direction LR
        VANT["Nest (locked adapter)"] --> HOST["Host (IP / OS / roles)"]
        HOST --> SVC["Service (port / product / CPE)"]
        DIR["AD Principal (SharpHound)"] -.->|"admin / session"| HOST
        ADV["CISA KEV + EPSS Advisory"] -.->|"exact_version / product_only"| SVC
    end

    subgraph VAULT["Audit Trail & Secret Vault"]
        direction TB
        EVID["evidence.jsonl (SHA-256 hash chain)"]
        RAW["Raw Tool Output (/raw)"]
        DEPOT["Encrypted Depot (AES-256-GCM)"]
    end

    ATT -.->|"anchor"| HOST
    DEAD -.->|"blocks retry"| HOST
    FIND -.->|"anchor"| SVC
    FIND -.->|"verbatim quote"| RAW
    FACT -.->|"hashed entry"| EVID
```

### Raven and crows

The assistant can run as two roles, each on any provider and model: a **raven** that plans, and a **murder of crows** — short-lived parallel workers on a cheaper model, each handed one narrow task. The roles are separate processes, so a raven on one provider can direct crows on another.

Workers do not get a looser set of rules. Each one runs under the raven's own restrictions (MCP tools only, no shell, no approval rights) plus a per-worker bearer lease that `core` binds to its slice of addresses and its subset of tools. Hard caps on tool calls, tokens, and wall-clock seconds are counted by the harness, which ends the process when one is reached. A worker is told those caps in its task and sees the calls and seconds it has left in every tool answer, so that it can report before it is cut off. Every plan a worker proposes lands in the same approval queue, or under the same signed mandate, as the raven's. A worker's report is model text: it is bounded, shown, and never taken as evidence.

This is the newest part of CORVUS; treat it as experimental.

### Components in detail

- **Egress lock & VPN chain** (`core/src/turboharness/egress.py`): `egress.adapter` or `egress.chain` in `scope.yaml` defines the sole exit path for tool traffic. `gate` installs an `nftables` default-drop ruleset in the runner's namespace so only that adapter (or the configured OpenVPN / WireGuard hop chain) and replies to `core` can pass. Missing/down adapter fails closed. Before every job, `runner` verifies routing through the locked adapter and drops results if the adapter changes mid-run.
- **Multi-engagement & live VPN reload** (`core/src/turboharness/engagements.py`): engagements live under the `th-engagements` volume (seeded from `./engagements/` on first run), editable from the **Scope** tab. Uploading or pasting a WireGuard/OpenVPN profile saves it with gate-readable permissions and triggers `gate` to reload the tunnel and firewall rules without restarting containers.
- **Governed pivots** (`core/src/turboharness/pivot_gate.py`, `pivot_models.py`, `playbooks/pivot_session.py`): a segment that only a compromised host reaches is routed in as a kernel TUN (`pivot0`) that `gate` creates, with a route and an `nftables` line for the approved CIDRs only. The tunnel server (ligolo-ng) runs inside `gate` under an unprivileged uid with no effective capability, listening on the egress address for one admitted agent source; every other tool then reaches those addresses natively (`nmap` switches to connect scans by itself). A second transport, `ssh`, is for a jump host with SSH and a login the depot holds: the `pivot-ssh` container (an unprivileged uid, every capability dropped) opens the session with OpenSSH against a host key the operator confirmed, and answers the same kind of TUN with a small stack of this harness's own (`pivot_tun.py`); its SOCKS port is admitted for that uid alone and its own way out is the jump host alone. The stack answers a connection only after the jump host did, so a scan through it sees closed ports as closed and a dead host as down (the usual tool for this, tun2socks, completes the handshake itself, and through it every port of every host reads "open": measured in the lab). A pivot is operator-only: no autonomy level, mandate or worker can start one. The CIDRs are cut to the scope and re-checked every few seconds; an exclusion removes the route and the rule together. `core` renews a short lease, so a crashed core cannot leave a tunnel open; the kill switch ends the proxy. `core` commands `gate` over a private Unix socket that `runner` does not mount. Proven live by `lab/pivot/selftest.py`.

  **Chains.** A pivot can ride another (`via_pivot`), up to four deep, and each has its own tunnel, route and rule; the jump host of a later one has to be an address the pivot it rides reaches. On a later hop a `ligolo` agent listens instead of calling in (`agent -bind`), the proxy calls it through the pivots before it and takes it for the certificate fingerprint the operator pastes at approval and nothing else; a later `ssh` hop is another SSH session through them. Stopping a pivot stops the ones riding it, farthest first, and a pivot that is lost does the same. The graph shows the primary vantage as the **Nest** and each chained pivot hop as a **Perch** at its true depth.

  **Ports a firewall passes.** A pivot's own traffic (an agent calling in, the proxy calling a later agent, the SSH session to its jump host) leaves on a port from a fixed list that crosses client firewalls: 21, 22, 53, 80, 443, 88, 135, 139, 389, 445, 464, 636, 3268, 3269, 3389, 5985, 5986, 8080 and 8443 (443 unless the operator names another). The gate's rules pin each tunnel process to the one address, port and protocol (TCP) it was approved for, and drop both tunnel uids on every other interface, with a pivot up or without one, so a proxy can reach nothing from the engagement's own address and no tunnel process sends into a segment it was not approved for. The ports reached *through* a pivot are not limited: that is the traffic of the tools, which the scope governs.
- **Scope policy** (`core/src/turboharness/policy/scope.py`): `target tier × action class → allow / ask / deny` with the rule that fired. Exclusions, engagement time windows, and the kill switch override everything. Requested ranges are split so only allowed targets enter a plan.
- **Playbooks & typed tools** (`core/src/turboharness/playbooks/defs/`, `tools/`): fixed, typed request schemas act as the allowlist—no shell execution and no invented flags. Supports both `execute` (runner executes) and `render` (operator runs externally and uploads output).
- **Coverage & Mission** (`core/src/turboharness/coverage.py`, `mission.py`): counts every completed check against scope and surfaces untested ranges, unscanned hosts, partially scanned ports, and unidentified services.
- **Vulnerability intelligence (`Advisories`)** (`core/src/turboharness/intel.py`): local cache under `/data/intel/catalog.json` syncing **CISA KEV** and **FIRST EPSS** (plus offline JSON bundle import). Matches discovered banners/CPEs against advisories with `exact_version` vs. `product_only` confidence and stores per-engagement triage (`unreviewed`, `needs_verification`, `verified`, `patched`, `not_applicable`) in `intel_triage.json`. Never ingests or executes third-party PoC code.
- **Dual-graph state & SQLite WAL** (`core/src/turboharness/store.py`, `exploration.py`): engagement state persists in SQLite WAL mode (`/data/<engagement>/corvus.db`) across indexed tables alongside the append-only `evidence.jsonl` hash chain. Every finished plan feeds the **Exploration & Dead-End ledger** (surfaced in the GUI's **Assets | Exploration** toggle, `resume_brief`, and `exploration_summary`) so fresh sessions never retry patched checks or repeated failures.
- **MCP procedures & spend governors** (`core/src/turboharness/procedures.py`, `autonomy.py`, `assistant.py`): cross-tool workflows (`coverage-review`, `advisory-triage`, `finding-reporting`) are served via `procedure(id)` and logged in `evidence.jsonl` (`assistant_tool` trace). Token, turn, and USD spend caps pause unattended nudges automatically once reached.
- **Parallel workers** (`core/src/turboharness/workers.py`, `murder.py`): the worker runner and its caps live in the assistant service; `core` mints and revokes per-worker bearer leases, filters each worker's tool list, refuses out-of-slice targets, and rolls finished worker spend into the engagement budget.
- **Autonomy levels & mandates** (`core/src/turboharness/autonomy.py`): L0–L3 ceilings. At L2/L3 an operator can sign time-, target-, playbook-, and budget-bounded mandates. The kill switch revokes all mandates immediately.
- **Evidence-bound findings** (`core/src/turboharness/findings.py`): findings can only target discovered assets and must quote verbatim text verified against a completed step's raw output, validated against the embedded ATT&CK / OWASP WSTG / CWE taxonomy pack (`knowledge/`).
- **Directory data & escalation paths** (`core/src/turboharness/directory.py`): ingests SharpHound zips (uploaded via the graph or collected via a governed collection plan), matches computer objects to scanned hosts, and computes read-only shortest paths on the **Paths** tab.
- **Encrypted loot depot** (`core/src/turboharness/depot.py`): AES-256-GCM encrypted at rest with a key wrapped by the operator passphrase; unlocks on operator sign-in and locks on restart. Secret values never appear in logs.
- **Tamper-evident audit log** (`core/src/turboharness/evidence/log.py`): append-only, hash-chained JSONL verified on the **Evidence** tab, with raw tool artifacts stored beside it.
- **Files in the depot** (`core/src/turboharness/lootfiles.py`, `depot.py`): a value is at most 64 KiB, and has to be, since every item lives in `loot.json`, sealed whole and written again on every change. A file an engagement finds (a database backup, a directory dump, a disk image, a file kept because a share rule hit it) is loot too, and is kept apart: one sealed file per item on disk, with an ordinary depot item holding its name, size and digest. There is no maximum size for one file. What bounds it is the engagement's quota, which the operator sets on the **Depot** tab (20 GiB by default), and the disk, with 2 GiB kept in reserve; a file that cannot be taken in is refused with the number. It is sealed in 4 MiB chunks under AES-GCM as it streams in from the runner, never whole in memory (512 MiB: 13 MiB of memory at the most), each chunk bound to its place and to whether it was the last, so a file cut short, a chunk moved or a file of another depot does not open. A download is checked whole before its first byte, and only an operator can make one: the assistant sees a file's name, size and digest, never its content.

## Enforced controls

| Control | Where |
|---|---|
| Nothing runs without operator approval (or signed mandate) | plan state machine; approval & mandates exist only in the operator-authenticated GUI API |
| Out-of-scope and excluded targets never run | `core` trims at plan creation, re-checks per step, `runner` checks independently |
| No shell, no free-form flags | typed Pydantic request models on both `core` and `runner` |
| Account lockout governor | Every job that logs in (33 runner routes, not only `spray`) is held to a count, per account, of the logins CORVUS has sent: `core/src/turboharness/lockout.py`, enforced in `runner` below approval, in the one function that starts a job. A login is written to the runner's own ledger before it is sent and counts until the domain's observation window has passed with nothing new; it stops counting only on positive proof that it was accepted, and a success resets nothing. An account with no attempt to spare is skipped and named; jobs on one domain take turns. No limit readable from the domain and none declared, an account or domain that cannot be named, a ledger that cannot be read or is new and unseeded: nothing is sent. No autonomy level, mandate or request field turns it off. |
| Assistant isolated to MCP tools + dedicated egress firewall | `assistant.py` / `augur` (zero shell/web tools) inside `assistant-gate`'s `nftables` default-drop namespace (allows only `core:8787`, the host's LLM ports only when `TH_ASSISTANT_ALLOW_HOST_LLM=1`, public DNS/HTTPS 443; drops private/metadata/target CIDRs) |
| Parallel workers stay inside their slice | per-worker bearer lease bound to addresses and a tool subset; tool-call, token, and time caps counted by the harness |
| Tool traffic leaves via the locked adapter / VPN chain only | `nftables` default-drop installed by `gate`; `runner` lacks `NET_ADMIN` and verifies route before/after every job; fails closed |
| Targets cannot reach `runner` or `core` | `runner` listens on the internal control network only |
| Least-privilege containers | `assistant`, `assistant-gate`, `gate`, and `runner` drop all capabilities; `assistant-gate` adds back only `NET_ADMIN`, `runner` only `NET_RAW`; `gate` adds `NET_ADMIN` for the rules, routes and tunnels, and `SETUID`/`SETGID` for one step: starting a pivot's tunnel server as an unprivileged uid; `pivot-ssh` runs as one unprivileged uid with nothing added |
| Pivots are operator-only and CIDR-locked | a pivot never rides a level or a mandate; `gate` routes and admits the approved CIDRs only, re-reads the scope every 3 s (route and rule go together), holds a lease the core renews, and runs the tunnel server with no privilege; each tunnel process can reach one address on one port from a fixed list, and a later hop's agent is pinned by its certificate fingerprint |
| An SSH pivot's login touches two containers | `core` reveals it at approval and sends it over a private Unix socket to `pivot-ssh` (unprivileged uid, no capability, pinned host key); neither `gate` nor `runner` mounts that socket; `pivot-ssh`'s SOCKS port is its uid's alone and it can reach the jump host only |
| A tunnel reports what the jump host sees | through either transport `nmap` finds only the ports that are open and the hosts that are up; checked against ground truth in `lab/pivot/selftest.py` (the SSH stack is this harness's own because the off-the-shelf one failed that check) |
| GUI and API are not exposed to the network | `compose.yaml` publishes `core` on `127.0.0.1:8787` only |
| Kill switch | denies all policy evaluations, tears down live relay listeners, revokes mandates & worker leases, cancels plans, and stops running tools, murders, and assistant turns |
| No invented findings | asset must be discovered; evidence quotes verified verbatim against raw tool output; operator confirms |
| Secrets & API keys never logged or echoed | depot values encrypted with AES-256-GCM; provider API keys/tokens stored write-only in `th-assistant`; `evidence.jsonl` logs metadata only |
| Target text cannot pose as instructions | untrusted hostnames/banners arrive inside per-response `<<data:ID>>` nonce markers |
| Tamper-evident audit trail | hash-chained `evidence.jsonl`, verified in the **Evidence** tab |

## Known gaps

- **Account lockout:** the governor is tested with fakes and an injected clock, and has not yet run against a real domain controller. Not verified there: which failed logins raise `badPwdCount` (NTLM, Kerberos pre-authentication, an LDAP bind, a logon forwarded by a member server, a ticket or a certificate), so every login is counted alike; the wording of the observation-window line in `nxc --pass-pol` (if it does not match, the window is taken to be the longest a domain can set); and the directory read of `badPwdCount`/`lockoutTime` (`lockout_read.py`), which is per domain controller and does not see fine-grained password policies. The ledger counts what CORVUS sent: wrong passwords typed by an account's own user or sent by another tool are seen only when a spray is given a login that can read the directory. A password sent in a web form body is not recognised as a login and is not counted (HTTP Basic is; Bearer, Cookie and header credentials are tokens and are left out). Tools whose result is not proof of an accepted login keep counting every use, so a held account can run few jobs per window with them. A domain given only by its short name, a local account with no declared limit, and a plugin handed a secret without its account are refused, not guessed. A ledger that is lost is rebuilt from the active engagement's evidence log only.
- **VPN edge cases:** OpenVPN is proven against lab servers (`lab/vpn/`: a two-hop chain, `lab/vpn/selftest.sh`); WireGuard is implemented as an egress hop for a real Ludus profile (`lab/goad/`) and exercised in the gate's tests, with the live GOAD range still the P1-1 validation item. Multi-hop WireGuard chains and in-tunnel DNS resolution are built: `egress.chain` orders OpenVPN and WireGuard hops, each later one dialled through the one before, and `egress.dns` (up to three addresses, or `profile` for the last WireGuard hop's `DNS =` line) is written into the namespace's resolver file and held by the egress rules. Both are covered by the egress tests against the gate's simulated kernel (`core/tests/test_egress.py`); the multi-hop WireGuard path has not been run against live WireGuard servers, and in-tunnel DNS has not been run against a live resolver. SAML/browser VPNs and vendor clients (AnyConnect / GlobalProtect / Check Point) are still not built. `vantage/hyperv/` holds early scripts for carrying a vendor client in a Hyper-V VM; its egress fence is not finished, so it is lab-only (see its README).
- **Raw sockets:** `runner` keeps `NET_RAW` (nmap's raw scans and host discovery on a directly connected segment need it, and so does Responder). Raw frames do not pass the `nftables` output hook, so the lock does not hold a root process in `runner` that builds its own frames: they can leave by the control network, by a device the lock closed, or into a pivot's TUN for addresses outside the CIDRs that were approved. Against a tool run by mistake it is nothing, since the tools are bound to the locked adapter by their own flags (`nmap -e`, `Responder -I`); against a process that means it, it is a limit, measured in a throwaway namespace on kernel 6.6. The `ssh` pivot's SOCKS port is not part of it: the client binds it on `127.0.0.1` alone and the kernel drops hand-built frames to that address. A fence was built and set aside: for idle devices and pivot TUNs it worked and broke nothing, but `AF_XDP` sockets walk around any `nftables` fence (measured), so without a seccomp rule on that socket family it would be a partial answer with a kernel floor of its own. Over a VPN tunnel there is no link layer, so this matters on a directly connected segment and on pivots.
- **Pivoting:** two ways through a jump host: a ligolo-ng agent the operator places and starts by hand (the approval card shows the exact command), or an SSH login the harness makes (password or private key from the depot, host key confirmed by the operator; TCP only, and not yet tried against a Windows or OpenSSH server other than the lab's). Several pivots at once, and a chain of up to four, the two ways mixed as needed (lab-proven for every pairing over two hops). Not built yet: the harness uploading the agent itself. A listener on the far side of a pivot is built for the ligolo transport: a relay session names an active Perch, the gate runs `listener_add` on it (an address inside the pivot's approved CIDRs) and delivers the forwarded connection back through the tunnel to the relay; `relay_stop` and the kill switch run `listener_stop`, and a listener that cannot be removed is left open with its exact close command. The pivot and relay tests cover it with a stand-in proxy; it has not yet been run against a real Perch, and ligolo-ng v0.9.3 answers `listener_stop` through an interactive select, which the gate drives by the listener's own address and verifies by its id. The `ssh` transport has no equivalent unless the jump host's sshd allows gateway ports. Responder's name-resolution poisoning cannot work through a pivot at all: LLMNR and NBT-NS are multicast and broadcast queries, which a routed tunnel does not carry, so it has to run on the victim's own segment. Vendor VPN VMs are the other open case (`vantage/hyperv/`, above).
- **Plugins:** an out-of-tree plugin (`plugins/README.md`) is the operator's own program, run in `runner` under the scope policy, the egress lock and a per-plan approval. CORVUS verifies that its files are the ones whose manifest digest was approved; it does not review what the program does. Approving a digest for a client engagement is an API call (`POST /api/plugins/<id>/approve`): there is no page for it in the GUI yet. The plan, runner job and evidence path are covered by tests with a stand-in runner; a plugin has not yet been run inside the `runner` container against a real one. A plugin that declares a cleanup stays in Left open until that cleanup runs cleanly.
- **Labs:** the Lab tab draws a range from its config before anything is deployed (router, VLANs, each machine with its template, size, address, domain and roles, the rules between VLANs), redraws it as the config is edited or a blueprint is loaded, and joins the drawing with the VMs Ludus has once the range is built. It lists the Ludus ranges of the configured user, switches to one in a click (its own lab engagement `lab-<rangeID>`, the range's networks in scope, its WireGuard profile as the way out; optional power-on), and builds the selected range: edit its config or start from a blueprint on the server, save, deploy (all of it, or only chosen steps, roles or VMs), follow the log, read the logs of earlier deploys, snapshot when the deploy ends in SUCCESS, abort, destroy its VMs or one VM. It also creates an empty range and deletes one that has no VMs, powers and snapshots chosen VMs (create with or without memory, revert, delete), sets what testing mode lets through, shows the range as `/etc/hosts` lines or an Ansible inventory, saves a range's config as a blueprint, builds templates and follows the build log, and installs or removes Ansible roles and collections by their Galaxy name. Checked against a live Ludus 2.3.11 server: every read, a one-VM deploy with its follow-up snapshot, and a per-VM snapshot made and deleted. Not run against the live server, only against a stand-in that answers as the Ludus client source says it does: the engagement switch, creating and deleting a range, destroying a VM, testing-mode access, saving a blueprint, building a template, installing a role. The snapshot that follows a deploy is held in memory: after a restart of `core` during a deploy it is not taken. The drawing is read-only: a range is changed by editing its config, not by dragging machines. Not built, and still done in Ludus itself: the VM console, users, groups and sharing a range or blueprint, blueprint sources, adding a template or role from local files, and roles for every user of the server. Composing a range from an engagement's assets is not built.
- **Model choice:** the Assistant tab offers each provider's own models (asked from the provider, or a fixed list for the Claude and Codex subscriptions) and a model that is not on the list is refused on save, for Raven and for the crows. The lists are read from documentation and tested against stand-ins: only Ollama's has been read from a real server. Z.ai and custom gateways document no model list, so one is tried and a model there may have to be saved as unverified; AWS Bedrock has no list here (it needs a signed AWS request). The fixed lists age: a model released after them is refused until the list in `assistant.py` is updated. `mythos` is kept as a Claude Code alias though Anthropic's alias table does not name it. The Assistant tab's select has not been seen in the running app.
- **Web application surface:** `web_probe`, `web_map` and `web_request` (MCP `web_inspect`, `core/src/turboharness/tools/web.py`) inspect internal HTTP/API endpoints: read-only fingerprinting (status, title, TLS subject/SANs/expiry, headers, auth schemes, SSO redirect targets), bounded GETs of an allowlisted metadata path set, and one governed request with an optional Depot credential (Bearer, Cookie, Basic or a named header). Redirects are not followed by the HTTP client: each hop is re-checked against the plan's networks and a metadata hard-deny, and an out-of-scope hop is reported as `redirect_blocked_out_of_scope` and never sent. What is not built: a recording HTTP proxy, browser automation or JavaScript rendering, multi-step/authenticated crawling, and any write beyond the one request an operator approves. Proven against a loopback HTTP server and a mocked transport (`core/tests/test_web.py`, `test_web_e2e.py`), not yet against a real internal application; TLS details are best effort, and response bodies are capped at 512 KiB.
- **Share classification:** `snaffle` runs CORVUS's own classifier with Snaffler's rule set, and it has only ever run against Samba lab servers (`lab/snaffle/`), never against a Windows file server or a real domain. A host that will not list its shares is asked for the well-known names instead (SYSVOL, NETLOGON, ADMIN$, C$ to Z$) and the error file says which were read, which exist and were refused, and which gave no answer; every other share on such a host stays unseen unless the plan names shares. Over a share it does what Snaffler.exe does. It also walks NFS exports (NFSv3, AUTH_SYS, CORVUS's own client), which pySnaffler needed an unlicensed library for; that has run against one user-space server in the lab (`nfs-ganesha`) and no other. It can keep the files a rule hits, 20 files a plan and no size limit per file (Snaffler.exe caps a kept file at 10 MB): the job streams them into its hold on the runner, the engine seals each into the depot as a file of its own, and the engagement's file quota bounds the whole. Account names can be looked for in files' text (Snaffler's -u). A dry run opens no file (every file is judged by its name, extension and path) and a listing names every share, folder and file the walk saw: neither is Snaffler.exe's. A Kerberos login (an AES key or a ticket) is built and has not yet run against a real domain. An operator can give a plan rule files of their own (laid over Snaffler's set, or replacing it): they are the operator's, not Snaffler's and not vetted by CORVUS, they are checked when the plan is made against what the classifier implements (a rule that would never act is refused, not accepted), and a pattern that backtracks badly stalls the run until the job's timeout. The assistant cannot give them. Target discovery is built: `hosts_from_directory` takes file-server candidates from the collected directory (SMB/file SPNs, a file-server-like name or description, or a server OS; deduplicated and scope-filtered, each with a resolved address), and `--dfs` resolves MS-DFSC referrals, walking a resolved target share only when its server is already one of the plan's hosts and reporting a domain/DC referral rather than following it. Both are unit-tested — directory fixtures and synthetic referral packets — and neither has yet run against a Windows domain or a real DFS namespace; a candidate without a resolved address is skipped, and a referral to a server outside the plan's hosts is refused.
- **Antigravity CLI runtime:** the raven and the crows can run on Google's Antigravity CLI (`agy`, pinned to 1.5.30). **It is not shown to work for engagement work.** On the one model tried (Claude Sonnet through Antigravity), offering CORVUS's real tools — all 79, or only the first five — had every response blocked by Antigravity's own content safety filters, on a harmless request, before any tool was called; the same run with two harmless stand-in tools went through. CORVUS reports such a turn as failed, in the CLI's words; it does not reword its tools to get past a provider's filter. Each blocked turn is tried five times by the CLI and spends the input tokens of each try (about 35,000 a try with the whole catalog listed). Whether a Gemini model, or another plan, is treated the same is not known. The restriction to the CORVUS tools was observed on that version, not promised by Google: the CLI has no documented switch that removes its built-in tools. CORVUS starts it with an agent defined with no tools (which was seen to leave it the listed CORVUS tools and three built-ins that cannot act without a shell: `list_resources`, `read_resource`, `manage_task`), deny rules for commands, files and URLs, a hook that refuses every other tool name, and a check of the CLI's own event stream that ends the run, as denied, at the first step that is not a CORVUS tool. That check is closed: besides a response and a CORVUS tool it lets by only the step kinds known to do nothing, and a kind this version was never seen to write ends the run like a foreign tool would (so a new kind in a later version stops runs, it does not pass unseen). The deny rules do not cover web search or subagents, and the hook lets a call through when the hook itself fails, so the agent definition and the stream check are what carry the guarantee; the stream check acts after the CLI has announced a step, not before it. For that reason CORVUS refuses to start any other version of the CLI until the proof has been run again on it (see [Development](#development)). Everything live was run in a throwaway container against a stand-in MCP server, on that one model: no run on a Gemini model, none against `core` itself or inside the Compose stack, none against a real engagement. A conversation resumed after its run directory had been removed and written again kept its memory and its tools. `agy` never runs in auto mode or with `--dangerously-skip-permissions`; an action it refuses because headless mode cannot ask is reported as denied even though the CLI exits 0 with status `SUCCESS`. The sign-in from the GUI was run against the real CLI as far as a rejected code; a completed sign-in was done from a terminal. The CLI keeps its own sign-in in the `th-assistant` volume (a Google OAuth token whose scope includes `cloud-platform`); CORVUS checks that the file is there and never opens it. The CLI sends usage telemetry to Google on its own (`play.googleapis.com`), signed in or not. A subscription run has no price: its tokens are reported and its cost is shown as unknown. The models an account may use depend on the account, so the signed-in CLI is asked for them (`agy models`, which asks Google on the CLI's own sign-in) and a model is checked against that list; while the CLI is not signed in or cannot answer, a model typed in is saved as unverified after the operator confirms. The format of that list was read from one account at 1.5.30. An MCP server added to the CLI's own configuration in the volume would be offered to it beside CORVUS's, so the runtime reports itself not ready while one is there.
- **Build reproducibility:** every base and lab image is pinned by digest. `core`'s own Python dependencies are installed from the tracked `core/uv.lock` with `uv sync --frozen` (uv itself pinned to 0.13.15), and the Claude Code CLI is pinned to 2.1.332 instead of the `stable` channel. The other tool environments are pinned in `core/Dockerfile` (Impacket 0.13.1, certipy-ad 5.1.0, mitm6 0.3.0, the krbrelayx commit; Codex rust-v0.177.3 and the Antigravity CLI 1.5.30 by archive digest). Still floating: `apt` packages follow the distribution, so a rebuild can differ there.
- **No independent audit:** the enforcement described above is tested in this repository but has not been reviewed by a third party.

## Development

```sh
# Backend tests (Python 3.12+)
cd core
uv sync --frozen --extra dev
# Full suite, up to eight workers. Use .venv/bin/python on Linux/macOS.
.venv/Scripts/python -m pytest -p no:cacheprovider -n auto --maxprocesses=8 --dist=worksteal
# For a single test or debugging, omit the parallel flags. Add --durations=20 to profile.

# Frontend dev server & tests
cd ../gui
npm install
npm test
npm run dev                                             # GUI on :5173, proxies /api to :8787
npm run build                                           # tsc --noEmit && vite build
```

**Moving the Antigravity CLI pin.** The fence around `agy` rests on behaviour the CLI does not document, so the version is held in three places that a test keeps together: the archive URL and digest in `core/Dockerfile`, the version check on the line below them, and `AGY_PROVEN_VERSION` in `core/src/turboharness/agy_cli.py` (the harness starts no other version). Before moving them, install the new version somewhere disposable, sign in (`agy login --no-browser`), and replay the proof:

```sh
python core/scripts/agy_fence_check.py --model <a model the account has quota for>
```

It runs the real CLI four times against a stand-in MCP server, on a request for a shell command, a file write, a file read, a fetch, a web search and a subagent, and exits 0 only if the fenced runs attempted nothing but the MCP tool and the unfenced ones were reported as denied. It uses a little of the account's quota and writes the raw streams it saw, which are where the samples in `core/tests/fixtures/agy/` come from. If it exits 1, do not move the pin.

CI (`.github/workflows/ci.yml`) runs the same backend tests, frontend tests, and frontend build on every push and pull request to `main`.

## Layout

```
core/         Python: policy, playbooks, tools, engagements, intel (KEV/EPSS), depot, API, MCP, runner, gate, assistant
gui/          React + TypeScript + React Flow web GUI (Vitest unit tests)
engagements/  Seed engagement folders (demo/scope.yaml); runtime edits persist in th-engagements volume
lab/          Optional lab configs (GOAD WireGuard example, two-hop OpenVPN self-test, pivot self-test with a jump host)
operator/     Operator workspace copied into the assistant container (.mcp.json, CLAUDE.md, guard hook)
plugins/      Out-of-tree plugins, mounted read-only into core and runner (README.md is the contract; the rest is yours and untracked)
vantage/      Experimental Hyper-V scripts for a VM that carries a vendor VPN client (lab-only)
assets/       Logo and emblem
compose.yaml  Docker Compose stack: core, gate, runner, assistant (+ optional --profile lab targets)
```

## Creating a new engagement

Create engagements directly in the GUI under the **Scope** tab (**+ New** → choose blank or a preset → set `kind: client` or `lab`, in-scope CIDRs/domains, exclusions, authorization metadata, and adapter or VPN profile → **Save & Activate**).

If authoring `scope.yaml` manually, record authorization metadata so it appears in `resume_brief` and the Mission setup check:

```yaml
authorization:
  purpose: Internal penetration test of Example Corp
  authorized_by: J. Doe, CISO, Example Corp
  reference: RoE 2026-014
  contact: soc@example.invalid
```

Authorization metadata is context and audit record—it grants no permissions on its own; scope tiers, exclusions, time windows, and operator approvals always govern execution.

Declare the client's lockout policy when the domain will not give it to an anonymous read. It is the operator's field: no assistant tool writes it, the scope form keeps it as written, and the runner reads it from the file itself.

```yaml
lockout:
  domains:
    corp.example:            # by DNS name
      threshold: 5           # wrong passwords that lock an account; 1 or more, never "off"
      window_minutes: 30     # how long the domain keeps counting them
      netbios: CORP          # optional: so a login given as CORP\user is counted on this domain
  local_accounts:            # accounts that live on one machine, and web logins by bare name
    threshold: 5
    window_minutes: 30
```

Where the policy can also be read, the stricter of the two applies (the lower threshold, the longer window). A declaration can only make CORVUS send less: "lockout is off" is believed only when the domain itself says so. Each job's evidence record (`lockout`) says which limit applied and whether it was read or declared.

## License

Licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see [LICENSE](LICENSE).

## Credits & inspirations

CORVUS builds on ideas, research, and open-source tooling from across the security and AI engineering communities. Special thanks to:

### Architecture & agent runtime inspirations

- **[ARTEX](https://github.com/BaaRai/ARTEX)** ([@BaaRai](https://github.com/BaaRai)) — architectural inspiration for dual-graph exploration tracking, planner/worker orchestration, and multi-thread operator chat.
- **[Norma](https://github.com/Autumn-27/Norma)** ([@Autumn-27](https://github.com/Autumn-27)) & **[BaaRai/Norma](https://github.com/BaaRai/Norma)** — design inspiration for CORVUS's standalone, multi-provider **AUGUR** agent loop and context compaction.
- **[caveman](https://github.com/JuliusBrussee/caveman)** ([@JuliusBrussee](https://github.com/JuliusBrussee)) — concise operator chat output plugin integrated into the assistant workspace.

### Offensive tooling, labs & threat intelligence

- **[Nmap](https://nmap.org/)** — host discovery, port scanning, and service detection.
- **[NetExec](https://github.com/Pennyw0rth/NetExec)** ([@Pennyw0rth](https://github.com/Pennyw0rth) & contributors) — internal/AD protocol enumeration and execution.
- **[Impacket](https://github.com/fortra/impacket)** (Fortra) — `ntlmrelayx.py`, Kerberos, delegation, DACL, and secrets extraction tooling.
- **[Certipy](https://github.com/ly4k/Certipy)** ([@ly4k](https://github.com/ly4k)) — Active Directory Certificate Services enumeration and exploitation.
- **[BloodHound CE](https://github.com/SpecterOps/BloodHound)** (SpecterOps) & **[bloodhound-ce-python](https://github.com/dirkjanm/BloodHound.py)** ([@dirkjanm](https://github.com/dirkjanm)) — Active Directory attack-path collection and graph model.
- **[krbrelayx](https://github.com/dirkjanm/krbrelayx)** & **[adidnsdump](https://github.com/dirkjanm/adidnsdump)** ([@dirkjanm](https://github.com/dirkjanm)) — Kerberos relay and AD-integrated DNS tooling.
- **[pyGPOAbuse](https://github.com/Hackndo/pyGPOAbuse)** ([@Hackndo](https://github.com/Hackndo)) — Group Policy Object abuse from Linux.
- **[Responder](https://github.com/lgandx/Responder)** ([@lgandx](https://github.com/lgandx)) — LLMNR/NBT-NS/mDNS listener and capture tooling.
- **[Ligolo-ng](https://github.com/nicocha30/ligolo-ng)** ([@nicocha30](https://github.com/nicocha30)) — userland TUN pivoting without proxychains.
- **[Snaffler](https://github.com/SnaffCon/Snaffler)** (SnaffCon) — its default rule set is what classifies shares. It is GPL-3.0 data, vendored at commit `50ed783` with Snaffler's licence file and a NOTICE (`core/src/turboharness/rules/snaffler/`); the engine that applies it is CORVUS's own (`turboharness/shareclass.py`). pySnaffler, used for a time, is no longer in the runner image.
- **[Hashcat](https://hashcat.net/hashcat/)** — offline password cracking.
- **[GOAD](https://github.com/Orange-Cyberdefense/GOAD)** (Orange Cyberdefense) & **[Ludus](https://ludus.cloud/)** — Active Directory cyber-range environments used to test and validate CORVUS end-to-end.
- **[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)** & **[FIRST EPSS](https://www.first.org/epss/)** — vulnerability prioritization feeds powering the **Advisories** tab.

