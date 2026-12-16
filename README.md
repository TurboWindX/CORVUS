<p align="center">
  <img src="assets/corvus.png" alt="CORVUS" width="520" />
</p>

<h1 align="center">CORVUS</h1>

<p align="center">
  <strong>Governed autonomous offensive security.</strong><br/>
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

> **Authorized use only.** CORVUS is built strictly for authorized security assessments, red-team operations, and private lab ranges. You are solely responsible for obtaining written authorization before targeting any system.

CORVUS is an offensive security platform that runs AI assistants under governance. A planner, and optionally a set of short-lived parallel workers, propose the work; none of them executes anything. Every proposal is a typed request that CORVUS checks against the engagement's scope, the operator's approval (or a signed, bounded mandate), and a fail-closed network lock. Those checks live in code, outside the model.

Today it covers authorized internal engagements: Active Directory and the infrastructure around it (AD CS, SCCM, SQL Server, file shares), name poisoning and NTLM relay, internal web services, and segmented networks reached through pivots. It also builds the Ludus lab ranges you rehearse on, and runs your own tools as plugins under the same rules. Web application and cloud testing are in development.

The design premise is simple: **the language model is an untrusted component.** It has no shell, cannot approve its own plans, cannot widen its own scope, and cannot record a finding that the raw tool output does not support. A worker gets no more than the planner: the same rules, plus its own slice of addresses and a hard budget.

## Why CORVUS

Most agentic pentest frameworks give a model a shell and rely on prompt instructions to keep it safe. That works on a throwaway CTF box. It breaks down on a real engagement with Rules of Engagement, VPN tunnels, and a client who expects proof. The question CORVUS is built around is not *what can an autonomous agent do*, but *what can an organization safely authorize one to do*.

### 1. Governance by design

Authorization is enforced independently of the model.

- **No shell, no invented flags.** Whatever runs it (Claude Code, the Codex CLI, the Antigravity CLI, or CORVUS's own AUGUR loop), the assistant has no bash, file-write, or web tools (Claude Code, for one, is started with `--tools ""`) and can only propose typed MCP plans validated against strict allowlists.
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
- **Works where the client is.** Offline KEV bundle import for air-gapped networks, and LLM routes for subscriptions (Claude, ChatGPT through Codex, Google Antigravity), APIs (Claude, OpenAI, Gemini, AWS Bedrock, GLM, OpenRouter, DeepSeek, Deploy.com), local models (Ollama, LM Studio), and any custom OpenAI- or Anthropic-compatible endpoint.

## Screenshots

Six of the pages. **[All 23 pictures are in `assets/screenshots/`](assets/screenshots/README.md)**, one or more for every page of the GUI. They are taken by a script from an invented lab engagement (`npm run screenshots` in `gui/`): none shows a real network.

### Workspace — Live Topology, Mission & Inline Approvals
The graph of what has been found, the mission's state and next step, and the assistant's console with the plan that waits for approval.

![CORVUS Workspace](assets/screenshots/workspace.png)

### Multi-Thread Chat & Murder of Crows
Threads, the assistant's turn with its tool calls, the workers it sent out, and the approval bar.

![CORVUS Multi-Thread Chat and Murder of Crows](assets/screenshots/chat.png)

### Plans — Approval Queue & History
Every plan with the addresses it will run against, what the scope policy trimmed, and each step's command and result.

![CORVUS Plans](assets/screenshots/plans.png)

### Paths — Routes to Domain Admin
Routes from the accounts held to domain admin, computed from the directory collection, each step with its ATT&CK technique and the tool that takes it.

![CORVUS Paths](assets/screenshots/paths.png)

### Findings — Bound to Evidence
Each finding quotes the tool output it rests on. The operator confirms or dismisses; a retest records the fix.

![CORVUS Findings](assets/screenshots/findings.png)

### Dual-Role LLM Configuration (Raven + Murder of Crows)
The planner's model and the workers' model, side by side, with the per-worker limits.

![CORVUS Assistant and Murder of Crows Worker Role](assets/screenshots/assistant.png)

More: [host details, the exploration ledger, Relay, Left open, Depot, Cracking, Coverage, Advisories, Evidence, Scope, Network, Autonomy, providers, the local engine and Lab](assets/screenshots/README.md).

## Where CORVUS is not the right tool

CORVUS trades flexibility for predictable behavior. That is the wrong trade for some work:

- **Web application testing.** There is no browser automation and no intercepting HTTP proxy. An internal web app gets read-only fingerprinting, a bounded fetch of well-known metadata paths, and one governed request per approval, and no more.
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
   - **Footer:** Scope · Assistant · Network · Lab · Autonomy
2. **Scope & VPN (`Scope` tab or header engagement switcher)** — create, switch, archive/reset, or delete engagements directly in the GUI. Edit in-scope/excluded CIDRs and domains, pick a detected egress adapter, or upload/paste WireGuard (`.conf`) and OpenVPN (`.ovpn`/`.auth`) profiles and click **Use & Start** to persist the VPN chain and reload `gate` live.
3. **Assistant (`Assistant` tab)** — configure your LLM provider with zero terminal commands:
   - Click **Sign in with Claude** for your Claude subscription, or **OpenAI Codex (ChatGPT Subscription)** for browser device-code sign-in with ChatGPT Plus/Pro (credentials persist in the `th-assistant` volume).
   - Or **Google Antigravity (Subscription)**: click **Sign in with Google**, open the link, and paste the authorization code back. CORVUS runs the official Antigravity CLI (`agy`) headless with the CORVUS tools and none of its own (see [Known gaps](#known-gaps)).
   - Or configure **OpenAI API**, **Claude API**, **AWS Bedrock**, **GLM (z.ai)**, **Gemini**, **OpenRouter**, **DeepSeek**, **Deploy.com**, **Ollama**, **LM Studio**, or any custom OpenAI/Anthropic-compatible endpoint, test connectivity, and switch active provider/model from the header chip in the console.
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
| Use a local Claude Code terminal instead of the console | Generate a client token in **Assistant → MCP Access → Make a token**, paste its config into `operator/.mcp.json`, then run `cd operator && claude` (uses the guard hook in `operator/.claude/hooks/guard.py`). Develop CORVUS itself from the repository root. |
| Reset a forgotten passphrase | `docker compose exec core rm /data/operator.auth`, restart `core`, and a new setup token is printed. The loot depot key is wrapped by the old passphrase, so old depot values cannot be recovered and the **Depot** tab offers a clean wipe. |

## Architecture

| Component | Role |
|---|---|
| `core` | API and MCP server, scope policy, plan state machine, engagement state, evidence log. Serves the GUI. |
| `assistant-gate` | Dedicated `nftables` default-drop egress firewall owning `assistant`'s network namespace: allows only `core:8787` (MCP), DNS/HTTPS (443) to public endpoints (blocking private/metadata/target subnets), and optional host local LLM ports. |
| `assistant` | Isolated container running the assistant: Claude Code, the Codex CLI, the Antigravity CLI, or CORVUS's own AUGUR loop, inside `assistant-gate`'s namespace (`cap_drop: [ALL]`, no `NET_ADMIN`). MCP tools only: no shell, no file or web tools. |
| `local-llm` | Bundled Ollama for local models, reached by `assistant` on an internal network of its own, which `core` is not on. It holds no model until the operator installs one from the **Assistant** tab, where the operator also sets how long a model stays loaded ([docs/architecture.md](docs/architecture.md#local-models)). |
| `gate` | Owns the network namespace, the `nftables` default-drop ruleset, and the WireGuard/OpenVPN chain. |
| `runner` | Executes typed tool jobs inside `gate`'s namespace (shown as the **Nest** on the graph). No `NET_ADMIN`; verifies the route around every job. |
| `pivot-ssh` | The SSH end of an `ssh` pivot, in `gate`'s namespace: one unprivileged uid, every capability dropped. The only place a jump host's login ever is. |
| `gui` | React + TypeScript console, served by `core`: the graph and chat workspace, and pages for Plans, Relay, Left open, Paths, Depot, Cracking, Coverage, Advisories, Findings, Evidence, Scope, Assistant, Network, Lab and Autonomy. |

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

Treat this part as experimental.

### Components in detail

Each component, with the code it lives in, is described in [docs/architecture.md](docs/architecture.md): the network path (egress lock, VPN chain, governed pivots), policy and execution (scope policy, typed playbooks, autonomy and mandates, the account lockout governor), the assistant and its workers, state, evidence and findings, and the loot depot.

## Enforced controls

| Control | Where |
|---|---|
| Nothing runs without operator approval (or signed mandate) | plan state machine; approval & mandates exist only in the operator-authenticated GUI API |
| Out-of-scope and excluded targets never run | `core` trims at plan creation, re-checks per step, `runner` checks independently |
| No shell, no free-form flags | typed Pydantic request models on both `core` and `runner` |
| Account lockout governor | Every job that logs in (33 runner routes, not only `spray`) is held to a count, per account, of the logins CORVUS has sent (one for each host, module or file a job logs in for), enforced in `runner` below approval (`core/src/turboharness/lockout.py`). No limit readable or declared, an account or domain that cannot be named, a ledger that cannot be read: nothing is sent. No autonomy level, mandate or request field turns it off. The full rule is in [docs/architecture.md](docs/architecture.md#account-lockout-governor). |
| Assistant isolated to MCP tools + dedicated egress firewall | `assistant.py` / `augur` (zero shell/web tools) inside `assistant-gate`'s `nftables` default-drop namespace (allows only `core:8787`, the host's LLM ports only when the operator opens them in the **Assistant** tab ([docs/architecture.md](docs/architecture.md#local-models)), public DNS/HTTPS 443; drops private/metadata/target CIDRs) |
| Parallel workers stay inside their slice | per-worker bearer lease bound to addresses and a tool subset, never a relay tool; tool-call, token, and time caps counted by the harness; a lease nobody ends runs out by itself |
| Every MCP request requires a token | Core supplies the assistant and workers with separate credentials. For an external client, open **Assistant → MCP Access → Make a token** and copy the configuration into your client. [How MCP access works](docs/architecture.md#parallel-workers) |
| Tool traffic leaves via the locked adapter / VPN chain only | `nftables` default-drop installed by `gate`; `runner` lacks `NET_ADMIN` and verifies route before/after every job; fails closed |
| Targets cannot reach `runner` or `core` | `runner` listens on the internal control network only |
| Least-privilege containers | `core`, `assistant`, `assistant-gate`, `local-llm`, `gate`, and `runner` drop all capabilities, and none may gain a privilege it was not started with (`no-new-privileges`); `assistant-gate` adds back only `NET_ADMIN`, `runner` only `NET_RAW`; `gate` adds `NET_ADMIN` for the rules, routes and tunnels, and `SETUID`/`SETGID` for one step: starting a pivot's tunnel server as an unprivileged uid; `pivot-ssh` runs as one unprivileged uid with nothing added |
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

What is proven and what is not, one line an area. The detail, with how each thing was checked, is in
[docs/known-gaps.md](docs/known-gaps.md).

<!-- One row an area. Put the detail in docs/known-gaps.md, not here. -->
| Area | Proven | Not proven or not built |
|---|---|---|
| [Account lockout](docs/known-gaps.md#account-lockout) | Governor ledger (`threshold - MARGIN` across restart), `nxc --pass-pol` parsing, and `lockout_read.py` LDAP reads verified live against a Windows Server 2022 DC (GOAD). | Which failed login protocols raise `badPwdCount` is unverified (no failed logins sent), so every login is counted alike; fine-grained policies and web form bodies are not covered. |
| [VPN edge cases](docs/known-gaps.md#vpn-edge-cases) | Lab runs covered two-hop OpenVPN and single-hop WireGuard. Compose checks confirmed the runner group. Offline tests check DNS restrictions during startup and recovery. | Live DNS isolation during outages, end-to-end `egress.dns` resolution and multi-hop WireGuard remain unverified. A valid scope without `egress.dns` retains Docker DNS. SAML/browser VPNs and vendor clients are not built. |
| [Raw sockets](docs/known-gaps.md#raw-sockets) | The limit was measured in a throwaway namespace on kernel 6.6. | `runner` keeps `NET_RAW`, and hand-built frames do not pass the `nftables` lock. It matters on a directly connected segment and on pivots, against a process that means it. |
| [Pivoting](docs/known-gaps.md#pivoting) | ligolo-ng and SSH pivots, several at once and chains of up to four; every pairing is lab-proven over two hops. | The SSH transport is TCP only and untried beyond the lab's server. The far-side listener is covered by a stand-in only. The harness does not upload the agent. Responder's poisoning cannot work through a pivot. |
| [Plugins](docs/known-gaps.md#plugins) | Real plugin execution, `secret_env` scrubbing, 512 KiB output capping, and post-approval digest tamper rejection are proven inside the live `runner` container. | CORVUS does not review what a plugin does. Approving a digest has no page in the GUI. |
| [Labs](docs/known-gaps.md#labs) | Against a live Ludus 2.3.11 server: every read, a one-VM deploy with its snapshot, a per-VM snapshot made and deleted. | Everything else in the Lab tab ran against a stand-in only. The snapshot after a deploy is lost if `core` restarts. The VM console, users, groups and sharing are not built. |
| [Model choice](docs/known-gaps.md#model-choice) | The model lists are tested against stand-ins; Ollama's was read from a real server. | The other lists come from documentation. Fixed lists age; AWS Bedrock has none. The Assistant tab's select has not been seen in the running app. |
| [Web application surface](docs/known-gaps.md#web-application-surface) | `web_probe`, `web_map` and `web_request` are proven against a loopback HTTP server and a mocked transport. | Not yet run against a real internal application. No recording proxy, browser automation, JavaScript rendering or authenticated crawling. |
| [Share classification](docs/known-gaps.md#share-classification) | `snaffle` ran live against Windows Server 2022 (GOAD) over NTLM (DC + member) and Kerberos (member), plus Samba and `nfs-ganesha` labs. | Kerberos login against the GOAD DC hit `STATUS_MORE_PROCESSING_REQUIRED` (clock-skew `KRB_ERROR`); `hosts_from_directory` and `--dfs` referrals are unit-tested only. |
| [Antigravity CLI runtime](docs/known-gaps.md#antigravity-cli-runtime) | The restriction to the CORVUS tools is proven live at CLI 1.5.30, with stand-in tools, on one model. | **Not shown to work for engagement work:** with CORVUS's real tools offered, every request was blocked by Antigravity's content safety filters, on Claude Sonnet, Gemini 4 Neon and Gemini 4 Carbon. Google's route for such work, its allowlisted cyber models, is not built or tried. The restriction rests on CLI behaviour Google does not document. |
| [Codex CLI runtime](docs/known-gaps.md#codex-cli-runtime) | At CLI 0.177.3 on GPT-6.3 Astra the model calls the CORVUS tools and reaches nothing else, on a stand-in server, new and resumed; turns against `core` called two tools. A recorded run that left the CORVUS tools is ended as denied when replayed. | The check on the CLI's stream has ended no live run, and it sees an action only when the CLI writes it: the restriction itself is the CLI's settings, proven at one version. No campaign run; other Codex models not tried. |
| [Build reproducibility](docs/known-gaps.md#build-reproducibility) | Base and lab images are pinned by digest, `core`'s dependencies by `uv.lock`, CLIs/tools by version or digest; rebuilt stack verified live (2026-12-16). | `apt` packages follow the distribution, so a rebuild can differ there. |
| [No independent audit](docs/known-gaps.md#no-independent-audit) | The enforcement is tested in this repository. | It has not been reviewed by a third party. |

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

Before the pinned version of the Antigravity CLI or of the Codex CLI is moved, the proof of its restriction to the CORVUS tools has to be run again: see [Moving the Antigravity CLI pin](docs/architecture.md#moving-the-antigravity-cli-pin) and [Moving the Codex CLI pin](docs/architecture.md#moving-the-codex-cli-pin).

**Documenting a change.** This README is the front page and stays short. A change that adds a capability or a limit gets one row here (the component table, [Enforced controls](#enforced-controls) or [Known gaps](#known-gaps)) and its detail goes in `docs/`: how a component works in [docs/architecture.md](docs/architecture.md), what was proven and what was not in [docs/known-gaps.md](docs/known-gaps.md). Update the row and the detail in the same commit; do not grow a row into a paragraph.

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
assets/       Logo, emblem and screenshots
docs/         Reference: the architecture in detail, the known gaps in full
compose.yaml  Docker Compose stack: core, assistant-gate, assistant, local-llm, gate, pivot-ssh, runner (+ optional --profile lab targets)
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
- **[krbrelayx](https://github.com/dirkjanm/krbrelayx)**, **[adidnsdump](https://github.com/dirkjanm/adidnsdump)** & **[mitm6](https://github.com/dirkjanm/mitm6)** ([@dirkjanm](https://github.com/dirkjanm)) — Kerberos relay, AD-integrated DNS, and DHCPv6/WPAD poisoning tooling.
- **[pyGPOAbuse](https://github.com/Hackndo/pyGPOAbuse)** ([@Hackndo](https://github.com/Hackndo)) — Group Policy Object abuse from Linux.
- **[Responder](https://github.com/lgandx/Responder)** ([@lgandx](https://github.com/lgandx)) — LLMNR/NBT-NS/mDNS listener and capture tooling.
- **[Ligolo-ng](https://github.com/nicocha30/ligolo-ng)** ([@nicocha30](https://github.com/nicocha30)) — userland TUN pivoting without proxychains.
- **[Snaffler](https://github.com/SnaffCon/Snaffler)** (SnaffCon) — its default rule set is what classifies shares. It is GPL-3.0 data, vendored at commit `50ed783` with Snaffler's licence file and a NOTICE (`core/src/turboharness/rules/snaffler/`); the engine that applies it is CORVUS's own (`turboharness/shareclass.py`). pySnaffler, used for a time, is no longer in the runner image.
- **[Hashcat](https://hashcat.net/hashcat/)** — offline password cracking.
- **[Ludus](https://gitlab.com/badsectorlabs/ludus)** ([ludus.cloud](https://ludus.cloud/), Bad Sector Labs) & **[ludus-skills](https://gitlab.com/badsectorlabs/ludus-skills)** — Proxmox cyber-range automation integrated into the **Lab** tab and workspace skills.
- **[GOAD](https://github.com/Orange-Cyberdefense/GOAD)** (Orange Cyberdefense) — Active Directory cyber-range environment used to test and validate CORVUS end-to-end.
- **[The Hacker Recipes](https://thehacker.recipes/)** ([GitHub](https://github.com/The-Hacker-Recipes/The-Hacker-Recipes)) — internal/AD tradecraft reference shaping CORVUS's playbook surface and optional local mirror.
- **[MITRE ATT&CK](https://attack.mitre.org/)**, **[MITRE CWE](https://cwe.mitre.org/)**, & **[OWASP WSTG](https://github.com/OWASP/wstg)** (CC-BY-SA-4.0) — structured taxonomy pack backing finding references (`core/src/turboharness/knowledge/data/NOTICE`).
- **[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)** & **[FIRST EPSS](https://www.first.org/epss/)** — vulnerability prioritization feeds powering the **Advisories** tab.
- **[Ollama](https://github.com/ollama/ollama)** & **[React Flow](https://reactflow.dev/)** — bundled local model runtime and interactive topology/lab graph engine.

