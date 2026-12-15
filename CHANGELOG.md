# Changelog

Notable changes to CORVUS. This project has no tagged releases yet; entries collect under
"Unreleased" until a version is cut.

## [Unreleased]

### Fixed

- The Evidence page wrote the line of a plan as if every plan were a network scan: a plan of
  another playbook read "adcs_exploit on 10.42.10.10 (, , ports)", and a finished step of
  another tool read "up, open ports, output from runner". A plan now names its transport,
  profile and ports only when it recorded them, and a step that counted no hosts shows what
  its tool recorded. Seen while taking the README pictures; checked in the picture of the
  Evidence page, with records shaped as the core writes them, not against a running core.
- The Workspace graph fitted itself to the very edge of its canvas, with the top host under
  the toolbar, and the zoom buttons showed icons too small to read. Both came with
  @xyflow/react 13: it reads a numeric `fitView` padding as pixels where 12 read a share (so
  `0.24` became no margin), and it ships its CSS in a layer, which let the padding of our own
  buttons through. The padding is now `10%` of the canvas and the buttons have theirs back.
- A code review of the whole tree (2026-12-14) found these, now closed. A crow that left out
  its token was served by `/mcp` as the brain when `TH_MCP_TOKEN` was not set: core now makes a
  token of its own and hands it to the brain with each turn. Every MCP request requires a valid
  token, even when no workers are running. External clients that previously connected anonymously
  need a token from **Assistant → MCP Access**. A crow is never given a relay tool, the address a coercion
  is pointed at is held to its slice, and a lease nobody ends runs out by itself. An OpenVPN
  profile is read against a list of the
  directives a client needs, not a list of the ones to refuse, which `setenv opt <directive>`
  got past. The web tool no longer carries a credential to another origin on a redirect, sends
  a hop to the address it checked, and takes a name only if every address it resolves to is in
  the plan's networks. A file kept from a share can no longer be written outside the keep
  directory by its remote name, and is cut off at the size limit while it arrives. The runner
  no longer reports a job as done before its check of the egress lock and its clean-up are
  over. The operator's sign-in counts failed attempts only and is safe to call from two
  requests at once; credential files are written whole, readable by their owner alone.
- A job that logs in for several hosts, modules or files is counted on the lockout ledger for
  each of them, and runs only if the account has room for all: a share classification of more
  hosts than the account has attempts to spare is refused. A spray given `DOMAIN\user` or
  `user@domain` names no longer drops them as accounts without room.
- In the GUI, proposing, approving, rejecting and stopping a pivot sent a body core could not
  read, so those buttons failed. The scope window moved by the browser's offset from UTC each
  time the scope was loaded and saved. A save of the scope form no longer drops a custom
  action matrix, the egress DNS servers or the addresses of the two restricted tiers, none of
  which the form shows. Polling stops for a hidden console and map, and an answer to an
  earlier request no longer replaces a later one.
- An AUGUR turn stopped by its token cap no longer leaves a tool call without its answer in
  the conversation (the next turn was refused by the provider), a provider's answer is read to
  16 MiB and no further, and the check of a provider's address no longer holds the event loop.
  The **Test** button of a provider reads the model list through the same address guard as the
  list itself. A provider other than Claude Code no longer waits on Claude Code being
  installed.
- In the Compose stack, core now trusts the Host header of its own address on the `brain`
  network, for the app and for the MCP endpoint's own check. Before, every request of the
  assistant's MCP client was answered `400 Invalid host header`, so no AUGUR provider connected
  for Raven or the crows, and the Antigravity route could not read its tools. Claude Code and
  Codex were not affected. A test keeps `TH_ALLOWED_HOSTS` in step with `TH_CORE_ADDR`.
- A host pattern in `TH_ALLOWED_HOSTS` (`*.corp.example`, or `*`) now works for the MCP endpoint.
  The MCP library's own host check cannot express a pattern and answered `421` to every host
  the pattern was written for; with a pattern in the list that check is off, the Host header is
  held by the app's own check and the Origin header by a check of core's, so a page of a site
  core does not trust still cannot call the endpoint.
- A Codex brain or crow can call the CORVUS tools again. The Codex CLI (0.177.3) has the current
  models call tools from JavaScript they write, run by a second program the image does not carry,
  so every call failed while the turn was recorded as a success. CORVUS now names its tools as
  direct function calls and keeps that program switched off and uninstalled, approves calls to
  its own MCP server alone, switches subagents off by their own key, and has the CLI read the
  whole workspace guide. `core/scripts/codex_fence_check.py` replays the proof that the model
  reaches nothing but the CORVUS tools. See `docs/known-gaps.md`.
- A Codex run that reaches for anything but a CORVUS tool is ended as denied, for the brain and
  for a crow, as an Antigravity run is: its stream is read with a closed list, where an item
  CORVUS did not know was skipped. A turn in which the CLI made none of the model's tool calls,
  and a run that cannot reach CORVUS's MCP server, end as errors and are no longer recorded as
  successes. A tool's own error answer is shown as failed, and a warning of the CLI's is shown in
  the Assistant tab.
- `mythos` is no longer offered as a model name for the Claude subscription or the Anthropic API:
  Claude Code refuses it ("There's an issue with the selected model (mythos)", seen at 2.1.332),
  and a role saved with it was shown as verified while every turn failed. `claude-mythos-5-2` is
  offered in its place; a role saved as `mythos` loads, is reported not ready, and is told that id.

### Changed

- Three more tabs are split into sections, as the Assistant tab was. **Depot**: *Loot*,
  *Tickets & Certs*, *Hashes & Export*, *Import & Storage*. **Network**: *Egress &
  Reachability*, *Pivots (Perches)*, *Diagnostics*; a pivot that waits for approval is behind
  the second section and is counted in a badge beside the section names. **Scope**: the editor
  has *Scope*, *Egress & VPN* and *Basics & Reset*, a save bar that stays in view, a mark for
  unsaved changes and **Discard changes**. The assistant console is resized by dragging its top
  edge (double-click to reset) and folded with one button; the three size buttons are gone. The
  Assistant tab's Roles section shows the engagement's spend against its caps, with a link to
  Autonomy. Nothing changed in `core`. The Scope tab's test for unsaved changes was run on a
  configuration read from the API (a chain and a window; an adapter and no window): none
  reported after loading, one after an edit. The new layouts were not seen in a browser.

- The Assistant tab is split into four sections: **Roles** (the provider, model and effort of
  Raven and of the crows, side by side, each saved with its own button), **Providers**
  (sign-in, keys, the third-party switch), **Local Engine** (the bundled models, the keep-alive
  time, *Models on this machine*) and **MCP Access** (*Your own MCP client*). A provider's
  credentials are saved under Providers and the provider is given to a role under Roles: two
  steps where *Save & Activate* was one. Raven's effort is saved with **Save Raven**, no longer
  at once on change. A role can be saved only on a provider that is ready. Nothing changed in
  `core`: the same routes are called. Seen in the built GUI without sign-in (the four sections
  render, no console error); no save was made through it.

- In the Compose stack, `core` and `local-llm` drop every capability, and every service runs
  with `no-new-privileges`. `local-llm` is on a network of its own with the assistant
  (`10.213.252.0/29`), off the network `core` is on. `assistant-gate` is built as an image of
  its own with the firewall tools and none of the runner's. Built and started on
  2026-12-14, with no job run through it yet (`docs/known-gaps.md`, Build reproducibility);
  rebuild with `docker compose up --build -d`.
- CI installs the backend from `uv.lock`, and its workflow token can only read the repository.
- Dependency updates that Dependabot had proposed, taken together: in the GUI, React 19.3,
  vite 8.4 with its React plugin 6.3, `@xyflow/react` 13.1 (its `colorMode` is now
  `forceColorMode`) and TypeScript 7.0 (which wants the types of vite's asset imports:
  `src/vite-env.d.ts`); in core, fastapi 0.168.0; the GUI's build image and CI on Node 26; a
  newer build of NetExec (1.5.1+1428); and the lab targets on nginx 1.29, redis 8 and alpine
  3.25. The Python images stay on 3.13: NetExec's image ships its environment for that Python
  and the runner image does not build on another, so Dependabot no longer proposes a new
  Python minor. The newer NetExec was built into the runner image and imported; it has not
  been run against a lab.
- The GUI's test runner moves from vitest 3.2.7 to 5.1.2, which closes the five advisories open
  against the repository: two critical in `tinypool` (no longer a dependency) and three
  moderate in `vitest` and `@vitest/mocker`. All five were in tools of the test run, none in
  what is built into the GUI or shipped in an image.

### Added

- The Hyper-V VM that carries a vendor VPN client has a fence on its uplink
  (`vantage/hyperv/Set-UplinkFence.ps1`, run on the host): Hyper-V extended port ACLs on the
  VM's adapter, so the rules sit on the virtual switch and hold for the harness's containers
  as well as for Windows, which the lock inside the VM could not do. With it on, the uplink
  carries the VPN gateway's address and the VM's DHCP lease and nothing else.
  `Test-UplinkFence.ps1` measures it with packets and puts everything back: run on
  2026-12-15 against the VM, 35 checks passed (only the address given as the gateway answers,
  from Windows and from a container; no name lookup; nothing sent one way arrives, over IPv4
  or IPv6; the VM gets its lease back). Plain port ACLs were tried first and set aside: they
  also stop ARP, so the VM loses its gateway when its neighbour cache empties. Not done: a
  run with a vendor client connected, so the folder stays lab-only.
- A core that runs inside that VM shows the fence on the Network page: "Uplink fence (on the
  host)", on with its gateways, open, or no report, each marked "reported by the host" with
  the report's age. Nothing in the VM can see rules on the host's switch, so the host script
  reads them back after every change and writes what it read into the VM's memory file system
  (gone at every start of the VM); core reads it only when `TH_VANTAGE_REPORT` is set, which
  `vantage/hyperv/guest/compose.vantage.yaml` does and nothing else. It is a report, not a
  measurement, and core decides nothing on it. "Fenced" is said only of the fence's own rules:
  one rule it does not write turns the report to "take it as open"
  (`vantage/hyperv/Test-FenceReport.ps1`, made-up rules, no elevation). Core takes typed values
  from the file and no text, since the network status is also given to the assistant
  (`core/tests/test_vantage_report.py`). The host's writing into the running VM is part of the
  35 checks above. The card was looked at with the screenshot script and invented answers; it
  has not been seen in a harness running in the VM.
- `vantage/hyperv/vantage.ps1` is one door to that folder's scripts (`status`, `new`, `install`,
  `send`, `harness`, `fence`, `unfence`, `test`, `reset`, `connect`). `New-VpnVm.ps1` no longer
  names a drive of its own for the VM: it goes where Hyper-V on the computer keeps its
  machines, or where `-Folder` says.
- The README screenshots are taken by a script: `npm run screenshots` in `gui/` opens the GUI in
  headless Chromium (Playwright, a development dependency) and answers every `/api` request from
  `gui/screenshots/fixtures.ts`, an invented lab engagement, so no core runs and nothing of a
  real network is in a picture. The fixtures are typed against the GUI's API types and are part
  of the type check: a changed endpoint fails `npm run build` until they follow. A request with
  no fixture, an error on the page or a view that did not render fails the run, and no picture
  is replaced. Two runs give the same files byte for byte. The three pictures were retaken.
- Twenty more pictures, one or more for each page of the GUI that had none: a host's details
  and the exploration ledger in the Workspace, Plans, Relay, Left open, Paths, Depot, Cracking,
  Coverage, Advisories, Findings, Evidence, both sections of Scope and of Network, Autonomy,
  the Providers and Local Engine sections of the Assistant, and Lab. All pictures now live in
  `assets/screenshots/` (the three earlier ones moved there and lost the `screenshot-` of
  their names), with a `README.md` the script writes that shows them all under a title and a
  caption each; the README shows six and links to that page. Each picture is one file in
  `gui/screenshots/views/` with the answers its page asks for, over the shared engagement of
  `fixtures.ts`; `--only <names>` takes some of them and `--out <folder>` writes them
  elsewhere. A page longer than the window names its own height. The shared fixtures now
  carry the names the core writes (`plan-…` and `finding-…` ids, the assistant recorded as
  `brain`, the titles and kinds of the ADCS plans), so the three earlier pictures were retaken
  too. The MCP Access section, Hashes & Export in the Depot and the Lab's Build section have
  no picture.
- Two settings of the local models are made in the **Assistant** tab, where each was an
  environment variable and a restart. *Models on this machine* opens and closes the ports of a
  model server on the operator's own machine (Ollama, LM Studio, vLLM) in the assistant's
  firewall: core sends the choice to `assistant-gate` over a control socket on a volume the
  assistant container does not mount, at most eight ports and none below 1024, each change in
  the evidence log. `TH_ASSISTANT_ALLOW_HOST_LLM` and `TH_ASSISTANT_LOCAL_PORTS` decide only
  until the operator has chosen once. *Keep a model loaded for* sets how long a model of the
  bundled engine stays in memory after its last use, with no restart of the engine. In the
  stack, core reads the firewall's state over the socket; no port has been opened there and
  the keep-alive has not met a loaded model yet (docs/known-gaps.md).
- A token for an MCP client of the operator's own (an editor, a second assistant), made in the
  **Assistant** tab under *Your own MCP client*: no environment variable. It is shown once,
  with the entry for the client's `.mcp.json`; core keeps its SHA-256 only. **Replace token**
  ends the one in use at once and **Revoke** ends it; both are in the evidence log, without
  the token. A client that brings it is served as the brain is, while crows run too.
- DeepSeek's API and Deploy.com as providers of their own for Raven and the crows, on the AUGUR
  runtime. Both count as third-party APIs (the opt-in applies and the evidence log records it),
  each has its own key, the model list is read from the endpoint, and a run's cost is reported
  as unknown. Before, DeepSeek could only be reached as a custom local endpoint, which reported
  a cost of 0 and skipped the third-party record.
- Model choice in the Assistant tab: the model of Raven and of the crows is chosen from what the
  provider offers (`core/src/turboharness/model_list.py`, `GET /api/assistant/models`). A model
  that is not on the provider's list is refused on save; where no list can be read the operator
  confirms and the model is saved as unverified, which the tab and the evidence log show. A model
  saved by an earlier version still loads and is reported as not ready until it is corrected.
- Google Antigravity CLI (`agy`) as a runtime for the raven and the crows
  (`core/src/turboharness/agy_cli.py`, provider "Google Antigravity (Subscription)"). The official
  CLI is run headless, pinned to 1.5.30, with the CORVUS MCP tools and none of its own: an agent
  defined with no tools, deny rules, a hook, and a check of its event stream that ends a run as
  denied at the first step that is not a CORVUS tool. A run the CLI refused without asking is
  reported as denied, never as a success. Tokens are reported; the cost of a subscription run is
  unknown, not zero. Sign-in is from the Assistant tab (a link and a pasted code).
  `core/scripts/agy_fence_check.py` replays the proof of the fence on a signed-in CLI. The models
  offered are the ones the signed-in CLI lists (`agy models`). Proven on one model in a throwaway
  container with stand-in tools; with CORVUS's real tool descriptions offered, every request was
  blocked by Antigravity's content safety filters, on that model and on Gemini 4 Neon. See
  `docs/known-gaps.md`.
- Account lockout governor (`core/src/turboharness/lockout.py`): the runner keeps a count, per
  account, of the logins it has sent, and holds every job that logs in to it, below approval. An
  account with no attempt to spare is skipped; jobs on one domain take turns; the count survives
  a restart. The operator can declare a domain's limit in `scope.yaml` (`lockout:`). Tested with
  fakes; not yet run against a real domain controller.
- Dependabot version updates for `core/uv.lock` (uv), `gui/package-lock.json` (npm), the GitHub
  Actions in CI, Dockerfile images (including digest-only pins), and Compose images.
- `SECURITY.md`: private vulnerability reporting, the dependency-update policy, and the pinned
  dependencies that Dependabot cannot track.
