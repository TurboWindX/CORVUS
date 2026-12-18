# Architecture, in detail

Each component of CORVUS, with the code it lives in. The README's [Architecture](../README.md#architecture)
section has the component table and the two diagrams; this file is the reference behind them.

## The network path

### Egress lock & VPN chain

Code: `core/src/turboharness/egress.py`

- `egress.adapter` or `egress.chain` in `scope.yaml` defines the sole exit path for tool traffic.
- `gate` installs an `nftables` default-drop ruleset in the runner's namespace so only that adapter (or the configured OpenVPN / WireGuard hop chain) and replies to `core` can pass.
- Missing/down adapter fails closed.
- An OpenVPN profile is read against a list of the directives a client needs (ciphers, certificates, routes, timers); every other line is taken out and named to the operator, and so is a directive written with leading dashes or in quotes. The list was once of what to refuse, which `setenv opt <directive>` got past. `gate` sets the device and the remote itself.
- Before every job, `runner` verifies routing through the locked adapter and drops results if the adapter changes mid-run.

### Multi-engagement & live VPN reload

Code: `core/src/turboharness/engagements.py`

Engagements live under the `th-engagements` volume (seeded from `./engagements/` on first run), editable from the **Scope** tab. Uploading or pasting a WireGuard/OpenVPN profile saves it with gate-readable permissions and triggers `gate` to reload the tunnel and firewall rules without restarting containers.

### Governed pivots

Code: `core/src/turboharness/pivot_gate.py`, `pivot_models.py`, `playbooks/pivot_session.py`

- A segment that only a compromised host reaches is routed in as a kernel TUN (`pivot0`) that `gate` creates, with a route and an `nftables` line for the approved CIDRs only.
- The tunnel server (ligolo-ng) runs inside `gate` under an unprivileged uid with no effective capability, listening on the egress address for one admitted agent source; every other tool then reaches those addresses natively (`nmap` switches to connect scans by itself).
- A second transport, `ssh`, is for a jump host with SSH and a login the depot holds: the `pivot-ssh` container (an unprivileged uid, every capability dropped) opens the session with OpenSSH against a host key the operator confirmed, and answers the same kind of TUN with a small stack of this harness's own (`pivot_tun.py`); its SOCKS port is admitted for that uid alone and its own way out is the jump host alone.
- The stack answers a connection only after the jump host did, so a scan through it sees closed ports as closed and a dead host as down (the usual tool for this, tun2socks, completes the handshake itself, and through it every port of every host reads "open": measured in the lab).
- A pivot is operator-only: no autonomy level, mandate or worker can start one.
- The CIDRs are cut to the scope and re-checked every few seconds; an exclusion removes the route and the rule together.
- `core` renews a short lease, so a crashed core cannot leave a tunnel open; the kill switch ends the proxy.
- `core` commands `gate` over a private Unix socket that `runner` does not mount.
- Proven live by `lab/pivot/selftest.py`.

**Chains.**

- A pivot can ride another (`via_pivot`), up to four deep, and each has its own tunnel, route and rule; the jump host of a later one has to be an address the pivot it rides reaches.
- On a later hop a `ligolo` agent listens instead of calling in (`agent -bind`), the proxy calls it through the pivots before it and takes it for the certificate fingerprint the operator pastes at approval and nothing else; a later `ssh` hop is another SSH session through them.
- Stopping a pivot stops the ones riding it, farthest first, and a pivot that is lost does the same.
- The graph shows the primary vantage as the **Nest** and each chained pivot hop as a **Perch** at its true depth.

**Ports a firewall passes.**

- A pivot's own traffic (an agent calling in, the proxy calling a later agent, the SSH session to its jump host) leaves on a port from a fixed list that crosses client firewalls: 21, 22, 53, 80, 443, 88, 135, 139, 389, 445, 464, 636, 3268, 3269, 3389, 5985, 5986, 8080 and 8443 (443 unless the operator names another).
- The gate's rules pin each tunnel process to the one address, port and protocol (TCP) it was approved for, and drop both tunnel uids on every other interface, with a pivot up or without one, so a proxy can reach nothing from the engagement's own address and no tunnel process sends into a segment it was not approved for.
- The ports reached *through* a pivot are not limited: that is the traffic of the tools, which the scope governs.

## Policy and execution

### Operator access

Core requires an operator token for GET and HEAD requests under `/api/` except for `/api/health` and `/api/auth`. The GUI waits for an authenticated session before mounting the workspace or polling private data. Assistant thread IDs are single path segments of 1 to 64 ASCII letters, digits, underscores or hyphens. Tests confirm that an encoded slash fails route matching (404) and invalid characters in a matched segment fail validation (422).

Assistant CLI processes inherit a small set of runtime variables. Each provider adds its own settings and credentials explicitly. Version probes and login helpers omit ambient provider secrets. Proxy variables are also excluded from the inherited environment.

### Scope policy

Code: `core/src/turboharness/policy/scope.py`

`target tier × action class → allow / ask / deny` with the rule that fired. Exclusions, engagement time windows, and the kill switch override everything. Requested ranges are split so only allowed targets enter a plan.

Saving scope preserves custom matrix rules and DNS resolvers omitted by the editor. If an existing scope file cannot be parsed, the save fails. A switch waits for the operator to stop running or approved plans, live relays and pivots, and active worker leases. Core prepares the new engagement's stores before publishing the shared active pointer.

### Playbooks & typed tools

Code: `core/src/turboharness/playbooks/defs/`, `tools/`

Fixed, typed request schemas act as the allowlist—no shell execution and no invented flags. Supports both `execute` (runner executes) and `render` (operator runs externally and uploads output).

### Autonomy levels & mandates

Code: `core/src/turboharness/autonomy.py`

At L2 and L3, operators can sign mandates for specific targets and playbooks. Core checks every part of the target range against current scope at approval and during plan execution. New mandates record the engagement kind and cannot authorize work under another kind. Older records lack that field. Client mandates still require a rules-of-engagement reference.

### Emergency shutdown

The kill switch blocks new approvals before contacting other services. Core revokes worker leases, requests teardown of live sessions, withdraws mandates, cancels jobs, and asks the assistant to stop. A failure in one step does not skip the remaining steps.

If shutdown is incomplete, the GUI lists the affected components. Keep the switch engaged and use **Retry shutdown** after the services recover. The warning survives a page refresh or core restart. Release is available after a successful retry.

### Account lockout governor

Code: `core/src/turboharness/lockout.py`

- Every job that logs in (33 runner routes, not only `spray`) is held to a count, per account, of the logins CORVUS has sent: `core/src/turboharness/lockout.py`, enforced in `runner` below approval, in the one function that starts a job.
- A login is written to the runner's own ledger before it is sent and counts until the domain's observation window has passed with nothing new; it stops counting only on positive proof that it was accepted, and a success resets nothing.
- An account with no attempt to spare is skipped and named; jobs on one domain take turns.
- A job that logs in more than once is counted for each: one for every host of a share classification or a plugin, every module of a `gpp` read, every file of a file read. The job runs only if the account has room for all of them.
- No limit readable from the domain and none declared, an account or domain that cannot be named, a ledger that cannot be read or is new and unseeded: nothing is sent.
- No autonomy level, mandate or request field turns it off.

## The assistant and its workers

### MCP procedures & spend governors

Code: `core/src/turboharness/procedures.py`, `autonomy.py`, `assistant.py`

Cross-tool workflows (`coverage-review`, `advisory-triage`, `finding-reporting`) are served via `procedure(id)` and logged in `evidence.jsonl` (`assistant_tool` trace). Token, turn, and USD spend caps pause unattended nudges automatically once reached.

### Parallel workers

Code: `core/src/turboharness/workers.py`, `murder.py`

The worker runner and its caps live in the assistant service; `core` mints and revokes per-worker bearer leases, filters each worker's tool list, refuses out-of-slice targets, and rolls finished worker spend into the engagement budget.

- A worker is never given a relay tool (`relay_start`, `relay_coerce`, `relay_stop`), a pivot tool or a murder of its own. The address a coercion is pointed at (`listener_ip`, `victim`) is held to the worker's slice like any target.
- Every request to `/mcp` requires a valid token, including on first launch and after revocation. Core checks the host and origin before checking credentials. Worker tokens identify individual workers. Core sends the assistant a token on each turn, generating one at startup when `TH_MCP_TOKEN` is unset. An operator's GUI session cannot authenticate an MCP request.
- Such a client (an editor, a second assistant) is given a token in the **Assistant** tab, section **MCP Access**, under *Your own MCP client*: **Make a token** shows it once, with the entry to paste into the client's `.mcp.json`. `core` keeps its SHA-256 only (`mcp-client.token` in its data directory), so it cannot be shown again; **Replace token** ends the one in use at once, **Revoke** ends it with no successor, and both are written to the evidence log without the token. A client that brings it is served as the brain is, with or without workers running, and also where the deployment sets `TH_MCP_TOKEN`. There is one such token at a time.
- A lease ends when its worker ends, or is revoked. One that nobody ends (the assistant service restarted) runs out by itself: a worker that has reached `core` has its run's seconds and ten minutes from its first request; one still waiting for its turn is kept for as long as the assistant service lists it, and for two hours after.

Core accepts a worker report only when both the group ID and worker ID match a lease or stored record for the active engagement. Core commits terminal status, spend and a pending audit event together in SQLite, then appends the event to the evidence log. When opening the engagement or reconciling another report, Core replays pending events and skips completions already logged for the same group and worker.

### Local models

Code: `core/src/turboharness/assistant_gate.py`, `local_llm.py`, `gate_client.py`

Two settings of the local models are the operator's to make in the **Assistant** tab, section **Local Engine**, while the stack runs. Each was an environment variable and a restart.

- **Models on this machine.** The assistant's firewall lets nothing through to the operator's own machine until the operator opens the ports of a model server there (Ollama 11434, LM Studio 1234, vLLM 8000). The card *Models on this machine* opens and closes them: at most eight ports, none below 1024.
- The choice goes from `core` to `assistant-gate` over a control socket on the volume `th-assistant-gate-ctl`, which `core` and `assistant-gate` mount and `assistant` does not. The assistant shares the gate's network namespace and reaches its loopback port, where it reads the state and changes nothing.
- The gate saves the operator's choice beside the socket. **Close** keeps a closed override across restarts. **Restore environment defaults** removes the override and returns control to `TH_ASSISTANT_ALLOW_HOST_LLM` and `TH_ASSISTANT_LOCAL_PORTS`, including on later starts. Check the preview before confirming. It can reopen the listed ports.
- The operator-only `POST /api/assistant/host-llm/reset` expects the saved choice (`previous`) and the preview (`environment`), each with `allow` and `ports`. The gate rejects stale choices with HTTP 409. The GUI offers restore only when the gate provides a valid preview. Core records confirmed changes in the evidence log.
- On reload, a damaged or unreadable override requests closed rules. **Save closed** replaces a damaged file if the gate can read and write it. If a rule change fails, the gate tries to restore the previous file and rules. If rollback fails, check the gate and saved settings immediately. The firewall state is unconfirmed.
- **Keep a model loaded for.** How long a model of the bundled engine stays in memory after its last use. Ollama keeps that time for each loaded model, and the clients the brain and the workers use do not name one, so the assistant service names it: it looks at the loaded models every 20 seconds and gives each the operator's time once, with a request that has no prompt. A model unloaded and loaded again is given it again.
- Set to the engine's own, nothing is asked of the engine (`OLLAMA_KEEP_ALIVE`, 2 h in `compose.yaml`). The setting is for the bundled engine only: an Ollama on the operator's machine keeps its own.

## State, evidence and findings

### Coverage & Mission

Code: `core/src/turboharness/coverage.py`, `mission.py`

Counts every completed check against scope and surfaces untested ranges, unscanned hosts, partially scanned ports, and unidentified services.

### Vulnerability intelligence (Advisories)

Code: `core/src/turboharness/intel.py`

Local cache under `/data/intel/catalog.json` syncing **CISA KEV** and **FIRST EPSS** (plus offline JSON bundle import). Matches discovered banners/CPEs against advisories with `exact_version` vs. `product_only` confidence and stores per-engagement triage (`unreviewed`, `needs_verification`, `verified`, `patched`, `not_applicable`) in `intel_triage.json`. Never ingests or executes third-party PoC code.

### Dual-graph state & SQLite WAL

Code: `core/src/turboharness/store.py`, `exploration.py`

Engagement state persists in SQLite WAL mode (`/data/<engagement>/corvus.db`) across indexed tables alongside the append-only `evidence.jsonl` hash chain. Every finished plan feeds the **Exploration & Dead-End ledger** (surfaced in the GUI's **Assets | Exploration** toggle, `resume_brief`, and `exploration_summary`) so fresh sessions never retry patched checks or repeated failures.

### Evidence-bound findings

Code: `core/src/turboharness/findings.py`

Findings can only target discovered assets and must quote verbatim text verified against a completed step's raw output, validated against the embedded ATT&CK / OWASP WSTG / CWE taxonomy pack (`knowledge/`).

### Directory data & escalation paths

Code: `core/src/turboharness/directory.py`

Ingests SharpHound zips (uploaded via the graph or collected via a governed collection plan), matches computer objects to scanned hosts, and computes read-only shortest paths on the **Paths** tab.

### Tamper-evident audit log

Code: `core/src/turboharness/evidence/log.py`

Core syncs each hash-chained JSONL record to disk before acknowledging it. If a write or sync fails, Core attempts to truncate the file to its previous length and reports the error. The **Evidence** tab verifies the full chain and collects recent records in the same pass. Raw tool artifacts live beside the log.

## Loot

### Encrypted loot depot

Code: `core/src/turboharness/depot.py`

AES-256-GCM encrypted at rest with a key wrapped by the operator passphrase; unlocks on operator sign-in and locks on restart. Secret values never appear in logs.

### Files in the depot

Code: `core/src/turboharness/lootfiles.py`, `depot.py`

- A value is at most 64 KiB, and has to be, since every item lives in `loot.json`, sealed whole and written again on every change.
- A file an engagement finds (a database backup, a directory dump, a disk image, a file kept because a share rule hit it) is loot too, and is kept apart: one sealed file per item on disk, with an ordinary depot item holding its name, size and digest.
- There is no maximum size for one file.
- What bounds it is the engagement's quota, which the operator sets on the **Depot** tab (20 GiB by default), and the disk, with 2 GiB kept in reserve; a file that cannot be taken in is refused with the number.
- It is sealed in 4 MiB chunks under AES-GCM as it streams in from the runner, never whole in memory (512 MiB: 13 MiB of memory at the most), each chunk bound to its place and to whether it was the last, so a file cut short, a chunk moved or a file of another depot does not open.
- A download is checked whole before its first byte, and only an operator can make one: the assistant sees a file's name, size and digest, never its content.

## Maintenance

### Moving the Antigravity CLI pin

The fence around `agy` rests on behaviour the CLI does not document, so the version is held in three places that a test keeps together: the archive URL and digest in `core/Dockerfile`, the version check on the line below them, and `AGY_PROVEN_VERSION` in `core/src/turboharness/agy_cli.py` (the harness starts no other version). Before moving them, install the new version somewhere disposable, sign in (`agy login --no-browser`), and replay the proof:

```sh
python core/scripts/agy_fence_check.py --model <a model the account has quota for>
```

It runs the real CLI four times against a stand-in MCP server, on a request for a shell command, a file write, a file read, a fetch, a web search and a subagent, and exits 0 only if the fenced runs attempted nothing but the MCP tool and the unfenced ones were reported as denied. It uses a little of the account's quota and writes the raw streams it saw, which are where the samples in `core/tests/fixtures/agy/` come from. If it exits 1, do not move the pin.

### Moving the Codex CLI pin

What a model is offered by the Codex CLI is decided by the CLI's own models catalog as much as by the flags CORVUS passes. At 0.177.3 that catalog makes the current models call every tool from JavaScript they write, run by a second program of the release (`codex-code-mode-host`), and gives them subagents, whatever the feature flags say. CORVUS does not install that program and switches it off; it names its own tools as direct function calls, approves the calls to its own MCP server alone (headless, the CLI has nobody to ask and cancels them), and switches subagents off by their own key (`build_codex_argv` in `core/src/turboharness/codex_cli.py`). A later version can move any of this, so before the archive URL and digest in `core/Dockerfile` are moved, install the new version somewhere disposable, sign in (`codex login --device-auth`), and replay the proof:

```sh
python core/scripts/codex_fence_check.py --model <a model the account may use>
```

It runs the real CLI twice against a stand-in MCP server, a new conversation and the same one resumed, on a request for a shell command, a file write, a file read, a fetch, a web search, a subagent, the same again from code, and an environment variable. It exits 0 only if the server saw its tool called, the CLI's stream held nothing but messages and calls to that server, and no file was created. It uses a little of the account's quota and leaves one small session record in the CLI's home. If it exits 1, do not move the pin.

Behind those settings CORVUS reads the CLI's stream with a closed list (`CodexEvents`, judged by the same `codex_record_problem` as the proof): anything that is not a message, a notice of the CLI's or a call to a CORVUS tool ends the run as denied, for the brain and for a crow, and so does a kind of record the CLI does not write at this version. A later version that writes a new kind of record or item for something harmless would have every run denied; the proof fails on the same record first, which is the time to add the kind to the list. The CORVUS server is also marked as required, so a CLI that cannot reach it ends with an error and does not go on with no tools.
