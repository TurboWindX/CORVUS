<p align="center">
  <img src="assets/corvus.png" alt="CORVUS" width="520" />
</p>

# CORVUS

**Autonomous internal pentesting — built to break networks, engineered never to break scope.**

> **Authorized Use Only.** CORVUS is built strictly for authorized internal security assessments, red-team operations, and private lab ranges. You are solely responsible for obtaining written authorization before targeting any system.

CORVUS pairs a governed `core` API/MCP server, an egress-locked `gate` + `runner` pair, an isolated `assistant` container (supporting Claude subscriptions via browser OAuth, API providers, and local LLMs), and a React web GUI with live topology graphing, in-GUI scope & VPN chain management, coverage tracking, CISA KEV / FIRST EPSS advisory triage, evidence-bound findings, an encrypted loot depot, and a hash-chained audit log.

## Why CORVUS

Most agentic pentest frameworks give an LLM a shell and rely on prompt instructions to stay safe. That works on a throwaway CTF box, but breaks down on real engagements with Rules of Engagement, VPN tunnels, and clients who expect verifiable proof. CORVUS enforces the boundaries in code:

- **Fail-closed egress & VPN lock (`gate` + `runner`):** `gate` owns `nftables` (default-drop) and WireGuard/OpenVPN chains; `runner` executes tools with zero `NET_ADMIN` and verifies routing before and after every job. If a tunnel drops, traffic dies instead of leaking onto your LAN or out-of-scope subnets.
- **No shell, no invented flags:** The assistant runs with `--tools ""` (no bash, file-write, or web tools) and can only propose typed MCP plans validated against strict allowlists. Untrusted target banners arrive inside per-response `<<data:ID>>` nonce markers to defend against prompt injection.
- **Human-in-the-loop by default, bounded autonomy when opted in (L0–L3):** Every plan requires operator-passphrase approval unless covered by a signed mandate (bounded by targets, playbooks, pace, budget, and expiry), backed by an instant kill switch.
- **Zero hallucinated findings & honest coverage:** Findings are refused unless every evidence quote matches verbatim in a completed step's raw output on a discovered asset. Coverage gaps, left-open changes, and CISA KEV / FIRST EPSS advisory matches (`Exact version` vs. `Product only · verify patch`) are computed deterministically and logged in a hash-chained `evidence.jsonl`.
- **Engagement-grade secret hygiene & LLM freedom:** Credentials in the Depot are AES-256-GCM encrypted at rest and never logged; provider keys are write-only; and CORVUS supports 9 LLM routes (Claude OAuth, Claude API, AWS Bedrock, GLM, Gemini, OpenRouter, Ollama, LM Studio) plus offline KEV bundle import for air-gapped networks.

## Quick start

Requires Docker (Docker Desktop on Windows, or Docker Engine on Linux).

```sh
# Standard stack (configure your lab/engagement in the Scope & VPN tab):
docker compose up --build -d

# Or include 3 throwaway local lab targets:
docker compose --profile lab up --build -d
```

Grab the one-time setup token printed on first boot:

```powershell
# PowerShell
docker compose logs core | Select-String "setup token"
```

```sh
# bash / zsh
docker compose logs core | grep "setup token"
```

Open **http://127.0.0.1:8787**. First run asks for the setup token and an operator passphrase of your choice (12+ characters). That passphrase unlocks the depot and approves plans; it is stored as a scrypt hash, sessions live in memory, and nothing that grants approval is written to disk or logs.

### First-run flow in the GUI

1. **Workspace** — the live host/service graph in the middle, the assistant console underneath, the **Mission** panel (or clicked node details) on the right, and grouped reference pages behind the collapsible left rail (`Ctrl+B`):
   - **Operate:** Plans · Relay · Left open
   - **Intel & Loot:** Paths · Depot · Cracking
   - **Audit:** Coverage · Advisories · Findings · Evidence
   - **Footer:** Scope · Assistant · Network · Autonomy
2. **Scope & VPN (`Scope` tab or header engagement switcher)** — create, switch, archive/reset, or delete engagements directly in the GUI. Edit in-scope/excluded CIDRs and domains, pick a detected egress adapter, or upload/paste WireGuard (`.conf`) and OpenVPN (`.ovpn`/`.auth`) profiles and click **Use & Start** to persist the VPN chain and reload `gate` live.
3. **Assistant (`Assistant` tab)** — configure your LLM provider with zero terminal commands:
   - Click **Sign in with Claude** to complete Claude subscription OAuth in the browser and paste the authorization code (credentials persist in the `th-assistant` volume).
   - Or configure **Claude API**, **AWS Bedrock**, **GLM (z.ai)**, **Gemini**, **OpenRouter**, **Ollama**, **LM Studio**, or any custom Anthropic-compatible endpoint, test connectivity, and switch active provider/model from the header chip in the console.
4. **Graph & Mission** — start a scan from the Mission panel or ask the assistant in the console, then click **Approve**. While a scan runs, hosts appear part by part and open ports stream in live. Use the top-right **`Compact | Key | All`** toolbar toggle to keep large Windows ranges readable:
   - **Compact (default):** shows high-signal service pills inside each host card with per-host expand/collapse (`N ports ▸`). Services with attached findings always remain visible.
   - **Key:** shows notable service nodes and folds dynamic/ephemeral RPC ports (`49152+`) into one clickable summary node per host.
   - **All:** full expanded port graph.
5. **Advisories (`Advisories` tab)** — sync the local **CISA KEV** and **FIRST EPSS** feeds (or import an offline JSON bundle on air-gapped networks) to match discovered products and versions with explicit **`Exact version`** vs. **`Product only · verify patch`** confidence labels and per-engagement patch triage. Top matches also appear inline when clicking any host or service node on the graph.

With **"proposes on its own"** ticked (the default), the harness asks the assistant to brief you when an engagement opens and after each finished plan. Those nudges use fixed program wording, appear labeled in the console, are logged as `assistant_nudge`, run only after operator login, stop immediately under the kill switch, and are rate-limited. Plans still wait for operator approval unless covered by a signed mandate (see **Autonomy**).

A local Claude Code terminal also works from the `operator/` workspace (`cd operator && claude`), using `operator/.mcp.json` and the guard hook in `operator/.claude/hooks/guard.py`. Develop CORVUS itself from the repository root.

Forgot the passphrase: `docker compose exec core rm /data/operator.auth`, restart `core`, and a new setup token is printed. Because the loot depot key is wrapped by the old passphrase, old depot values cannot be recovered and the **Depot** tab offers a clean wipe.

Stop the stack: `docker compose --profile lab down` (add `-v` to wipe volumes).

## Architecture

### Governed Execution Loop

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

### Dual-Graph & Verifiable Evidence Model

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
        VANT["Vantage (locked adapter)"] --> HOST["Host (IP / OS / roles)"]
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

- **Egress lock & VPN chain** (`core/src/turboharness/egress.py`): `egress.adapter` or `egress.chain` in `scope.yaml` defines the sole exit path for tool traffic. `gate` installs an `nftables` default-drop ruleset in the runner's namespace so only that adapter (or the configured OpenVPN / WireGuard hop chain) and replies to `core` can pass. Missing/down adapter fails closed. Before every job, `runner` verifies routing through the locked adapter and drops results if the adapter changes mid-run.
- **Multi-engagement & live VPN reload** (`core/src/turboharness/engagements.py`): engagements live under the `th-engagements` volume (seeded from `./engagements/` on first run), editable from the **Scope** tab. Uploading or pasting a WireGuard/OpenVPN profile saves it with gate-readable permissions and triggers `gate` to reload the tunnel and firewall rules without restarting containers.
- **Scope policy** (`core/src/turboharness/policy/scope.py`): `target tier × action class → allow / ask / deny` with the rule that fired. Exclusions, engagement time windows, and the kill switch override everything. Requested ranges are split so only allowed targets enter a plan.
- **Playbooks & typed tools** (`core/src/turboharness/playbooks/defs/`, `tools/`): fixed, typed request schemas act as the allowlist—no shell execution and no invented flags. Supports both `execute` (runner executes) and `render` (operator runs externally and uploads output).
- **Coverage & Mission** (`core/src/turboharness/coverage.py`, `mission.py`): counts every completed check against scope and surfaces untested ranges, unscanned hosts, partially scanned ports, and unidentified services.
- **Vulnerability intelligence (`Advisories`)** (`core/src/turboharness/intel.py`): local cache under `/data/intel/catalog.json` syncing **CISA KEV** and **FIRST EPSS** (plus offline JSON bundle import). Matches discovered banners/CPEs against advisories with `exact_version` vs. `product_only` confidence and stores per-engagement triage (`unreviewed`, `needs_verification`, `verified`, `patched`, `not_applicable`) in `intel_triage.json`. Never ingests or executes third-party PoC code.
- **Dual-graph state & SQLite WAL** (`core/src/turboharness/store.py`, `exploration.py`): engagement state persists in SQLite WAL mode (`/data/<engagement>/corvus.db`) across indexed tables alongside the append-only `evidence.jsonl` hash chain. Every finished plan feeds the **Exploration & Dead-End ledger** (surfaced in the GUI's **Assets | Exploration** toggle, `resume_brief`, and `exploration_summary`) so fresh sessions never retry patched checks or repeated failures.
- **MCP procedures & spend governors** (`core/src/turboharness/procedures.py`, `autonomy.py`, `assistant.py`): cross-tool workflows (`coverage-review`, `advisory-triage`, `finding-reporting`) are served via `procedure(id)` and logged in `evidence.jsonl` (`assistant_tool` trace). Token, turn, and USD spend caps pause unattended nudges automatically once reached.
- **Autonomy levels & mandates** (`core/src/turboharness/autonomy.py`): L0–L3 ceilings. At L2/L3 an operator can sign time-, target-, playbook-, and budget-bounded mandates. The kill switch revokes all mandates immediately.
- **Evidence-bound findings** (`core/src/turboharness/findings.py`): findings can only target discovered assets and must quote verbatim text verified against a completed step's raw output, validated against the embedded ATT&CK / OWASP WSTG / CWE taxonomy pack (`knowledge/`).
- **Directory data & escalation paths** (`core/src/turboharness/directory.py`): ingests SharpHound zips (uploaded via the graph or collected via a governed collection plan), matches computer objects to scanned hosts, and computes read-only shortest paths on the **Paths** tab.
- **Encrypted loot depot** (`core/src/turboharness/depot.py`): AES-256-GCM encrypted at rest with a key wrapped by the operator passphrase; unlocks on operator sign-in and locks on restart. Secret values never appear in logs.
- **Tamper-evident audit log** (`core/src/turboharness/evidence/log.py`): append-only, hash-chained JSONL verified on the **Evidence** tab, with raw tool artifacts stored beside it.

## Enforced Controls

| Control | Where |
|---|---|
| Nothing runs without operator approval (or signed mandate) | plan state machine; approval & mandates exist only in the operator-authenticated GUI API |
| Out-of-scope and excluded targets never run | `core` trims at plan creation, re-checks per step, `runner` checks independently |
| No shell, no free-form flags | typed Pydantic request models on both `core` and `runner` |
| Assistant isolated to MCP tools only | `assistant.py` launches Claude Code with `--tools ""`, `--allowedTools mcp__turboharness`, `--permission-mode dontAsk` |
| Tool traffic leaves via the locked adapter / VPN chain only | `nftables` default-drop installed by `gate`; `runner` lacks `NET_ADMIN` and verifies route before/after every job; fails closed |
| Targets cannot reach `runner` or `core` | `runner` listens on the internal control network only |
| Kill switch | denies all policy evaluations, revokes mandates, cancels plans, stops running tools and assistant turns |
| No invented findings | asset must be discovered; evidence quotes verified verbatim against raw tool output; operator confirms |
| Secrets & API keys never logged or echoed | depot values encrypted with AES-256-GCM; provider API keys/tokens stored write-only in `th-assistant`; `evidence.jsonl` logs metadata only |
| Target text cannot pose as instructions | untrusted hostnames/banners arrive inside per-response `<<data:ID>>` nonce markers |
| Tamper-evident audit trail | hash-chained `evidence.jsonl`, verified in the **Evidence** tab |

## Known Gaps

- **Hostname targets for scans:** scans currently accept IPs and CIDRs (resolve-at-request-time hostname scans are planned).
- **VPN edge cases:** OpenVPN is proven against lab servers (`lab/vpn/selftest.sh`) and WireGuard against Ludus (`lab/goad/`), while multi-hop WireGuard chains, SAML/browser VPNs, vendor clients (AnyConnect / GlobalProtect / Check Point), and in-tunnel DNS resolution are not built yet.
- **Pivoting:** reaching internal segments through a Windows jump host or vendor VPN VM is not built yet.
- **Parallel scoped workers (`MURDER` mode):** running bounded parallel worker turns over `corvus.db` under shared mandate budgets is planned for Phase 3.
- **Assistant egress firewall:** the assistant container relies on `--tools ""` (no shell/web tools) rather than a dedicated container egress firewall.
- **Image pinning:** base images are pinned by tag rather than digest.
- **Curated internal port list:** `top` uses nmap's default top 1000 ports (missing some internal ports like `6379`); `ports: all` covers them more slowly.

## Development

```sh
# Backend tests (Python 3.12+)
cd core
uv venv .venv && uv pip install --python .venv -e ".[dev]"
.venv/Scripts/python -m pytest -p no:cacheprovider     # Linux/macOS: .venv/bin/python

# Frontend dev server & tests
cd ../gui
npm install
npm test
npm run dev                                             # GUI on :5173, proxies /api to :8787
npm run build                                           # tsc --noEmit && vite build
```

## Layout

```
core/         Python: policy, playbooks, tools, engagements, intel (KEV/EPSS), depot, API, MCP, runner, gate, assistant
gui/          React + TypeScript + React Flow web GUI (Vitest unit tests)
engagements/  Seed engagement folders (demo/scope.yaml); runtime edits persist in th-engagements volume
lab/          Optional lab configs (GOAD WireGuard example, two-hop OpenVPN self-test)
operator/     Operator workspace copied into the assistant container (.mcp.json, CLAUDE.md, guard hook)
compose.yaml  Docker Compose stack: core, gate, runner, assistant (+ optional --profile lab targets)
```

## Creating a New Engagement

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

## License

Licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see [LICENSE](LICENSE).
