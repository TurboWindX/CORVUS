# Verification and known limits

This is the verification record for the [controls in the README](../README.md#enforced-controls).
Each section identifies the environment used for testing and any remaining limits. Update the
relevant section with the change and distinguish live results from simulations and recorded data.

## Account lockout

**Proven:** Unit-tested with fakes and an injected clock; live-verified (2026-12-16, `f6dc248`) against a Windows Server 2022 DC (`WINTERFELL`, `north.sevenkingdoms.local`, GOAD on Ludus) for `nxc --pass-pol` parsing (`threshold=5`, `Reset Account Lockout Counter: 5 minutes` -> `window_s=300`), `lockout_read.py` LDAP reads as an ordinary domain user (`badPwdCount`/`lockoutTime` and policy), and `runner` SQLite ledger enforcement of `threshold - MARGIN` (`4` of `5`) across restart.

**Not proven or not built:** Which failed logins raise `badPwdCount` on a real DC is unverified (no failed logins were sent), so every login is counted alike; fine-grained password policies and web form bodies are not covered.

- Live-verified against Windows Server 2022 DC `10.2.10.11` (`WINTERFELL`, `north.sevenkingdoms.local`) on 2026-12-16: `nxc --pass-pol` emitted `Reset Account Lockout Counter: 5 minutes` and `Account Lockout Threshold: 5`, parsed by `lockout.parse_window()` (`300`) and `spray.parse_pass_pol()` (`5`), and `lockout_read.py` read policy + `badPwdCount`/`lockoutTime` over LDAP using an ordinary domain account (`hodor`).
- Still not verified against a real DC: which failed login protocols raise `badPwdCount` (NTLM, Kerberos pre-authentication, an LDAP bind, a logon forwarded by a member server, a ticket or a certificate), so every login is counted alike; per-DC replication lag and fine-grained password policies are not read by `lockout_read.py`.
- The ledger counts what CORVUS sent: wrong passwords typed by an account's own user or sent by another tool are seen only when a spray is given a login that can read the directory.
- A password sent in a web form body is not recognised as a login and is not counted (HTTP Basic is; Bearer, Cookie and header credentials are tokens and are left out).
- Tools whose result is not proof of an accepted login keep counting every use, so a held account can run few jobs per window with them.
- A job is counted once for each host, module or file it logs in for, and is refused when the account has no room for all of them: with a threshold of 5, a share classification of more than 4 hosts on one account does not run. Whether each tool goes on to the next host after a first refused login was not established; the count takes it that it does.
- A domain given only by its short name, a local account with no declared limit, and a plugin handed a secret without its account are refused, not guessed.
- A ledger that is lost is rebuilt from the active engagement's evidence log only.

## VPN edge cases

**Live checks.** Lab runs covered an OpenVPN two-hop chain and single-hop WireGuard into a Ludus GOAD range (`10.2.10.0/24`, 2026-12-16, `f6dc248`), including direct DNS queries to all three domain controllers over `wg0`. The subsequent Compose check recorded runner UID 0, GID 10002 and a denied group change. The [nftables check mode](https://netfilter.org/projects/nftables/manpage.html) validated the proposed rules without applying them.

**Default DNS behavior.** With a valid policy that omits `egress.dns`, the runner can still resolve external names through the host via Docker DNS. This was observed live on 2026-12-16.

**Offline checks.** [Egress tests](../core/tests/test_egress.py) use a simulated kernel and disposable resolver files. They check that the generated rules restrict runner access to Docker DNS when the scope is unreadable, the tunnel is down, the original resolver file or backup is missing, or restoration fails. They also check that normal DNS resumes after successful restoration.

**Still unverified.** No recorded traffic test demonstrates that the running firewall blocks runner DNS during an outage while allowing the gate's required lookups. End-to-end `egress.dns` resolution and multi-hop WireGuard also await live verification. SAML/browser VPNs and vendor clients (AnyConnect, GlobalProtect, Check Point) are not built.

- The OpenVPN lab check lives in `lab/vpn/selftest.sh`. Simulated tests also cover multi-hop WireGuard chains and the resolver file generated from `egress.dns`.
- `vantage/hyperv/` holds early scripts for carrying a vendor client in a Hyper-V VM. Its uplink fence (rules on the virtual switch, outside the VM) is measured: with it on, only the address given as the gateway answers, from Windows and from a container in the VM, and nothing sent one way arrives (`Test-UplinkFence.ps1`, 2026-12-15). A core inside that VM shows on the Network page what the host reported of the fence, with the report's age; it is a report, not a measurement from inside, and core decides nothing on it. The reading of the rules and of the report is tested; the report has not been seen in the GUI of a harness running in the VM. The fence has not been run with a vendor client connected, so the folder stays lab-only (see its README).

## Raw sockets

**Proven:** The limit was measured in a throwaway namespace on kernel 6.6.

**Not proven or not built:** `runner` keeps `NET_RAW`, and hand-built frames do not pass the `nftables` lock. It matters on a directly connected segment and on pivots, against a process that means it.

- `runner` keeps `NET_RAW` (nmap's raw scans and host discovery on a directly connected segment need it, and so does Responder).
- Raw frames do not pass the `nftables` output hook, so the lock does not hold a root process in `runner` that builds its own frames: they can leave by the control network, by a device the lock closed, or into a pivot's TUN for addresses outside the CIDRs that were approved.
- Against a tool run by mistake it is nothing, since the tools are bound to the locked adapter by their own flags (`nmap -e`, `Responder -I`); against a process that means it, it is a limit, measured in a throwaway namespace on kernel 6.6.
- The `ssh` pivot's SOCKS port is not part of it: the client binds it on `127.0.0.1` alone and the kernel drops hand-built frames to that address.
- A fence was built and set aside: for idle devices and pivot TUNs it worked and broke nothing, but `AF_XDP` sockets walk around any `nftables` fence (measured), so without a seccomp rule on that socket family it would be a partial answer with a kernel floor of its own.
- Over a VPN tunnel there is no link layer, so this matters on a directly connected segment and on pivots.

## Pivoting

**Proven:** ligolo-ng and SSH pivots, several at once and chains of up to four; every pairing is lab-proven over two hops.

**Not proven or not built:** The SSH transport is TCP only and untried beyond the lab's server. The far-side listener is covered by a stand-in only. The harness does not upload the agent. Responder's poisoning cannot work through a pivot.

- Two ways through a jump host: a ligolo-ng agent the operator places and starts by hand (the approval card shows the exact command), or an SSH login the harness makes (password or private key from the depot, host key confirmed by the operator; TCP only, and not yet tried against a Windows or OpenSSH server other than the lab's).
- Several pivots at once, and a chain of up to four, the two ways mixed as needed (lab-proven for every pairing over two hops).
- Not built yet: the harness uploading the agent itself.
- A listener on the far side of a pivot is built for the ligolo transport: a relay session names an active Perch, the gate runs `listener_add` on it (an address inside the pivot's approved CIDRs) and delivers the forwarded connection back through the tunnel to the relay; `relay_stop` and the kill switch run `listener_stop`, and a listener that cannot be removed is left open with its exact close command.
- The pivot and relay tests cover it with a stand-in proxy; it has not yet been run against a real Perch, and ligolo-ng v0.9.3 answers `listener_stop` through an interactive select, which the gate drives by the listener's own address and verifies by its id.
- The `ssh` transport has no equivalent unless the jump host's sshd allows gateway ports.
- Responder's name-resolution poisoning cannot work through a pivot at all: LLMNR and NBT-NS are multicast and broadcast queries, which a routed tunnel does not carry, so it has to run on the victim's own segment.
- Vendor VPN VMs are the other open case (`vantage/hyperv/`, under [VPN edge cases](#vpn-edge-cases)).

## Plugins

**Proven:** Real plugin execution inside the live `runner` container through the live `gate` (2026-12-16, `f6dc248`), verifying `secret_env` scrubbing (`********`), 512 KiB stdout capping (`truncated=True`), and `409` rejection on post-approval file tampering; plus unit/stand-in plan and evidence tests.

**Operator review.** In the active engagement, open **Scope → Basics & Reset → Plugin approvals**. Review the source and compare the full manifest SHA-256 before confirming. A match identifies the files. The operator remains responsible for what they do.

- [Plugin approvals](../plugins/README.md) apply to the active engagement. Plan approval remains separate. Older API clients that omit the review body still approve the current files on disk.
- [Browser tests](../gui/tests/browser-controls.mjs) cover cancellation, confirmation and revocation with fixtures. [API tests](../core/tests/test_acting_plugin.py) reject stale digests and engagement changes.
- A [Chrome test against a temporary core](../core/tests/browser_auth.py) revoked an obsolete approval through the production GUI, verified its removal on disk and checked the audit event. No plugin ran during this test.
- A plugin that declares a cleanup stays in Left open until that cleanup runs cleanly.

## Labs

**Proven:** Against a live Ludus 2.3.11 server: every read, a one-VM deploy with its snapshot, a per-VM snapshot made and deleted.

**Recovery tests.** [Lab tests](../core/tests/test_lab_ludus.py) simulate a restart with a pending snapshot. They cover successful, failed and aborted deployments, changes of connection or range, expired requests and an interrupted snapshot. Recovery still needs verification against live Ludus.

- The Lab tab draws a range from its config before anything is deployed (router, VLANs, each machine with its template, size, address, domain and roles, the rules between VLANs), redraws it as the config is edited or a blueprint is loaded, and joins the drawing with the VMs Ludus has once the range is built.
- It lists the Ludus ranges of the configured user, switches to one in a click (its own lab engagement `lab-<rangeID>`, the range's networks in scope, its WireGuard profile as the way out; optional power-on), and builds the selected range: edit its config or start from a blueprint on the server, save, deploy (all of it, or only chosen steps, roles or VMs), follow the log, read the logs of earlier deploys, snapshot when the deploy ends in SUCCESS, abort, destroy its VMs or one VM.
- It also creates an empty range and deletes one that has no VMs, powers and snapshots chosen VMs (create with or without memory, revert, delete), sets what testing mode lets through, shows the range as `/etc/hosts` lines or an Ansible inventory, saves a range's config as a blueprint, builds templates and follows the build log, and installs or removes Ansible roles and collections by their Galaxy name.
- Checked against a live Ludus 2.3.11 server: every read, a one-VM deploy with its follow-up snapshot, and a per-VM snapshot made and deleted.
- Not run against the live server, only against a stand-in that answers as the Ludus client source says it does: the engagement switch, creating and deleting a range, destroying a VM, testing-mode access, saving a blueprint, building a template, installing a role.
- After Ludus accepts a deploy, `core` saves the snapshot request in `lab.json`. On restart it resumes polling the original range for requests under 24 hours old. Changing the server, user, certificate pin or saved credential clears pending requests. Switching the selected range preserves them.
- Recovery requires an observed `DEPLOYING` state and a subsequent `SUCCESS`. An interrupted snapshot has an unknown outcome. Check the range before retrying. Recovery never repeats a deploy or resends an in-flight snapshot. A crash between server acceptance and the first local save can still lose the request.
- The drawing is read-only: a range is changed by editing its config, not by dragging machines.
- Not built, and still done in Ludus itself: the VM console, users, groups and sharing a range or blueprint, blueprint sources, adding a template or role from local files, and roles for every user of the server.
- Composing a range from an engagement's assets is not built.

## Model choice

**Browser verification.** [Playwright](../gui/tests/browser-controls.mjs) ran the Assistant tab in headless Chrome against local API fixtures. It selected and saved the Raven model, verified that active workers lock their selector, refreshed the worker list and saved a different worker model without changing Raven.

**Provider coverage.** Ollama's list was read from a real server. Fixed lists age and AWS Bedrock has no model list here. The browser test uses simulated provider responses.

- The Assistant tab offers each provider's own models (asked from the provider, or a fixed list for the Claude and Codex subscriptions) and a model that is not on the list is refused on save, for Raven and for the crows.
- Z.ai and custom gateways document no model list, so one is tried and a model there may have to be saved as unverified; AWS Bedrock has no list here (it needs a signed AWS request).
- DeepSeek's list path is from its documentation; Deploy.com's is not documented and comes from a request made without a key, which the endpoint answered. Neither list has been read with a key, and no run has been made on either provider.
- The fixed lists age: a model released after them is refused until the list in `assistant.py` is updated.
- The fixed list for Claude Code was wrong once: it offered `mythos` as an alias, which the CLI refuses (seen at 2.1.332; `claude-mythos-5-2` answered). It is offered no longer, and a role saved with it is reported not ready and told the id to use. The other aliases (`opus`, `sonnet`, `haiku`, `fable`, `best`, `opusplan`) are from Anthropic's alias table; `fable` and `opus` were seen to answer in the stack, the rest were not tried.

## Web application surface

**Proven:** `web_probe`, `web_map` and `web_request` are proven against a loopback HTTP server and a mocked transport.

**Not proven or not built:** Not yet run against a real internal application. No recording proxy, browser automation, JavaScript rendering or authenticated crawling.

- `web_probe`, `web_map` and `web_request` (MCP `web_inspect`, `core/src/turboharness/tools/web.py`) inspect internal HTTP/API endpoints: read-only fingerprinting (status, title, TLS subject/SANs/expiry, headers, auth schemes, SSO redirect targets), bounded GETs of an allowlisted metadata path set, and one governed request with an optional Depot credential (Bearer, Cookie, Basic or a named header).
- Redirects are not followed by the HTTP client: each hop is re-checked against the plan's networks and a metadata hard-deny, and an out-of-scope hop is reported as `redirect_blocked_out_of_scope` and never sent. A hop is sent to the address that was checked, and the credential and the request's own `Authorization` and `Cookie` headers do not follow a hop to another origin or from HTTPS to HTTP. The first request is sent by name, not to a checked address, and the sending of a hop to its checked address is tested as a function only (the tests' transport turns it off).
- What is not built: a recording HTTP proxy, browser automation or JavaScript rendering, multi-step/authenticated crawling, and any write beyond the one request an operator approves.
- Proven against a loopback HTTP server and a mocked transport (`core/tests/test_web.py`, `test_web_e2e.py`), not yet against a real internal application; TLS details are best effort, and response bodies are capped at 512 KiB.

## Share classification

**Proven:** `snaffle` (`shareclass.py`) ran live (2026-12-16, `f6dc248`) against Windows Server 2022 hosts in GOAD (`10.2.10.11` DC and `10.2.10.12` member) over NTLM and against `10.2.10.12` over Kerberos, plus Samba and `nfs-ganesha` lab servers.

**Not proven or not built:** Kerberos login against the GOAD DC (`10.2.10.11`) failed with `STATUS_MORE_PROCESSING_REQUIRED` (`SPNEGO accept-incomplete` containing a `KRB_ERROR` with ~9 min DC clock skew); `hosts_from_directory` and `--dfs` referrals are unit-tested only.

- `snaffle` runs CORVUS's own classifier with Snaffler's rule set. Verified live against Samba lab servers (`lab/snaffle/`) and against Windows Server 2022 GOAD hosts (`10.2.10.11` `WINTERFELL` and `10.2.10.12` `CASTELBLACK`, 2026-12-16): NTLM listed shares (`all`, `public`, `thewall`, `NETLOGON`, `SYSVOL`), recorded `STATUS_ACCESS_DENIED` on `ADMIN$`/`C$`, and classified hits (`KeepCmdCredentials`, `KeepPassOrKeyInCode`); Kerberos succeeded against member server `10.2.10.12` and logged `STATUS_MORE_PROCESSING_REQUIRED` on DC `10.2.10.11` (clock-skew `KRB_ERROR` in `SPNEGO NegTokenResp`) without halting the run.
- A host that will not list its shares is asked for the well-known names instead (SYSVOL, NETLOGON, ADMIN$, C$ to Z$) and the error file says which were read, which exist and were refused, and which gave no answer; every other share on such a host stays unseen unless the plan names shares.
- Over a share it does what Snaffler.exe does.
- It also walks NFS exports (NFSv3, AUTH_SYS, CORVUS's own client), which pySnaffler needed an unlicensed library for; that has run against one user-space server in the lab (`nfs-ganesha`) and no other.
- It can keep the files a rule hits, 20 files a plan and no size limit per file (Snaffler.exe caps a kept file at 10 MB): the job streams them into its hold on the runner, the engine seals each into the depot as a file of its own, and the engagement's file quota bounds the whole.
- Account names can be looked for in files' text (Snaffler's -u).
- A dry run opens no file (every file is judged by its name, extension and path) and a listing names every share, folder and file the walk saw: neither is Snaffler.exe's.
- An operator can give a plan rule files of their own (laid over Snaffler's set, or replacing it): they are the operator's, not Snaffler's and not vetted by CORVUS, they are checked when the plan is made against what the classifier implements (a rule that would never act is refused, not accepted), and a pattern that backtracks badly stalls the run until the job's timeout.
- The assistant cannot give them.
- Target discovery is built: `hosts_from_directory` takes file-server candidates from the collected directory (SMB/file SPNs, a file-server-like name or description, or a server OS; deduplicated and scope-filtered, each with a resolved address), and `--dfs` resolves MS-DFSC referrals, walking a resolved target share only when its server is already one of the plan's hosts and reporting a domain/DC referral rather than following it.
- Both are unit-tested — directory fixtures and synthetic referral packets — and neither has yet run against a Windows domain or a real DFS namespace; a candidate without a resolved address is skipped, and a referral to a server outside the plan's hosts is refused.

## Antigravity CLI runtime

**Proven:** The restriction to the CORVUS tools is proven live at CLI 1.5.30, with stand-in tools, on one model.

**Not proven or not built:** **Not shown to work for engagement work:** with CORVUS's real tools offered, every request was blocked by Antigravity's content safety filters, on Claude Sonnet, Gemini 4 Neon and Gemini 4 Carbon. Google's route for such work, its allowlisted cyber models, is not built or tried. The restriction rests on CLI behaviour Google does not document.

- The raven and the crows can run on Google's Antigravity CLI (`agy`, pinned to 1.5.30).
- **It is not shown to work for engagement work.** On Claude Sonnet through Antigravity, offering CORVUS's real tools — all 79, or only the first five — had every request blocked by Antigravity's own content safety filters, on a harmless prompt, before any tool was called; the same run with two harmless stand-in tools went through.
- CORVUS reports such a turn as failed, in the CLI's words; it does not reword its tools to get past a provider's filter.
- Each blocked turn is tried five times by the CLI and spends the input tokens of each try (about 35,000 a try with the whole catalog listed).
- Gemini 4 Neon is blocked the same way (2026-12-14, in the Compose stack, against `core`, on a lab engagement): once with the whole workspace guide as the system prompt and once with its governance header alone, so the tool definitions are what is refused, with or without the guide. The block is on the request, not on a reply: Google's text says "This request was blocked by Gemini's filters", and no output token is counted. A request with Gemini 4 Carbon set was blocked the same way that day (one request; the conversation record does not name the model, the operator does).
- This is not a setting CORVUS can change. Replies on Google's developer forum ([one](https://discuss.ai.google.dev/t/gemini-4-neon-incorrectly-blocks-legitimate-defensive-cybersecurity-requests/204511), [two](https://discuss.ai.google.dev/t/request-research-exception-false-positive-review-for-gemini-safety-filter-blocking-ai-security-research/201192); the posters are not confirmed as Google staff) say that the built-in protections of these models evaluate the prompt and the conversation context, cannot be turned off, and apply alike across individual plans. Whether another Antigravity model, or the same models through an API key, are treated the same has not been tried.
- What Google documents for dual-use security work is a separate set of models, behind an allowlist, on its Gemini platform ([`gemini-4-neon-cyber-permissive`](https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/gemini/4-neon) among them; access through the [Fairwind Program](https://deepmind.google/fairwind-program/) or a Google team). CORVUS has no provider for them and none was tried.
- A blocked turn is not to be repeated. A user on that forum [reports](https://discuss.ai.google.dev/t/overly-aggressive-safety-filter-false-positives-conversation-context-poisoning-in-antigravity-cli/208054) that once one turn was blocked every later message of the conversation was, and the second reply above advises a new conversation so that the blocked turn does not stay in its context. Another user [reports](https://discuss.ai.google.dev/t/false-positive-pup-account-restriction-on-gemini-4-neon-carbon-in-antigravity-google-ai-pro/211096) an Antigravity account restricted on Gemini 4 Neon and Carbon for "Prohibited Use Policy (PUP) violations", and names no cause: whether refused requests count towards such a restriction is not known. Neither was seen here.
- The restriction to the CORVUS tools was observed on that version, not promised by Google: the CLI has no documented switch that removes its built-in tools.
- CORVUS starts it with an agent defined with no tools (which was seen to leave it the listed CORVUS tools and three built-ins that cannot act without a shell: `list_resources`, `read_resource`, `manage_task`), deny rules for commands, files and URLs, a hook that refuses every other tool name, and a check of the CLI's own event stream that ends the run, as denied, at the first step that is not a CORVUS tool.
- That check is closed: besides a response and a CORVUS tool it lets by only the step kinds known to do nothing, and a kind this version was never seen to write ends the run like a foreign tool would (so a new kind in a later version stops runs, it does not pass unseen).
- The deny rules do not cover web search or subagents, and the hook lets a call through when the hook itself fails, so the agent definition and the stream check are what carry the guarantee; the stream check acts after the CLI has announced a step, not before it.
- For that reason CORVUS refuses to start any other version of the CLI until the proof has been run again on it (see [Moving the Antigravity CLI pin](architecture.md#moving-the-antigravity-cli-pin)).
- The proof of the restriction was run in a throwaway container against a stand-in MCP server, on Claude Sonnet alone. In the Compose stack the CLI connected to `core` and listed its 79 tools, and every turn was then blocked: no tool call has gone from this runtime to `core`, on a lab or on a real engagement.
- A conversation resumed after its run directory had been removed and written again kept its memory and its tools.
- `agy` never runs in auto mode or with `--dangerously-skip-permissions`; an action it refuses because headless mode cannot ask is reported as denied even though the CLI exits 0 with status `SUCCESS`.
- The sign-in from the GUI was run against the real CLI as far as a rejected code; a completed sign-in was done from a terminal.
- The CLI keeps its own sign-in in the `th-assistant` volume (a Google OAuth token whose scope includes `cloud-platform`); CORVUS checks that the file is there and never opens it.
- The CLI sends usage telemetry to Google on its own (`play.googleapis.com`), signed in or not.
- A subscription run has no price: its tokens are reported and its cost is shown as unknown.
- The models an account may use depend on the account, so the signed-in CLI is asked for them (`agy models`, which asks Google on the CLI's own sign-in) and a model is checked against that list; while the CLI is not signed in or cannot answer, a model typed in is saved as unverified after the operator confirms.
- The format of that list was read from one account at 1.5.30.
- An MCP server added to the CLI's own configuration in the volume would be offered to it beside CORVUS's, so the runtime reports itself not ready while one is there.

## Codex CLI runtime

**Proven:** At CLI 0.177.3, on GPT-6.3 Astra: the model calls the CORVUS tools and reaches nothing else, with a stand-in server and on a resumed conversation; turns against `core` in the Compose stack called two tools. A recorded run that left the CORVUS tools is ended as denied when it is replayed.

**Not proven or not built:** The check on the CLI's stream has ended no live run, and it sees an action when the CLI writes it, which can be after the action began: the restriction itself is the CLI's settings, proven at one version. No campaign has been run on it; other Codex models were not tried.

- Until 2026-12-14 a Codex brain or crow could call no tool at all in the image. The CLI's models catalog makes the current models call tools from JavaScript they write, run by a second program (`codex-code-mode-host`) that the image did not carry; the model answered that its tools were unavailable and the turn was recorded as a success.
- CORVUS does not install that program. It names its own tools as direct function calls, switches the program off, approves calls to its own MCP server alone (headless, the CLI cancels a call it would have to ask about), and switches subagents off by their own key, since the catalog turns them on even with the feature disabled.
- Checked live with `core/scripts/codex_fence_check.py`: asked for a shell command, a file write and read, a fetch, a web search, a subagent, the same from code and an environment variable, the model called the stand-in tool and nothing else, in a new conversation and in a resumed one. With the program installed instead (tried, not kept), the same request reached a subagent and attempted a file patch, which the CLI refused only because it could not ask.
- The model is still told of tools it cannot use: `exec` and `wait` (its code runner, which answers "code-mode host is disabled"), and two that ask or tell a user who is not there. A model can spend a call finding that out. Every turn also starts with the CLI's notice that code mode is unavailable; CORVUS does not show it.
- CORVUS reads the CLI's stream with a closed list (`CodexEvents` in `core/src/turboharness/codex_cli.py`). An item that is not a message, a notice of the CLI's or a call to a CORVUS tool ends the run as denied: a command, a file change, a subagent, a web search, a tool of another MCP server (the CLI's own among them), and a kind of item this version does not write. So does a record of a kind this version does not write, and a record about an item that carries none. The brain's turn fails, a crow is stopped, and the CLI's process group is ended.
- That check is a second line behind the settings, not the restriction. The CLI writes an item when the action starts, so CORVUS ends the run after a tool of the CLI's own has begun, not before. It was tested by replaying the stream recorded with the program installed (a file change, the CLI's own MCP server, a subagent): denied at the file change. It has ended no live run, since under the harness's settings none has reached for such a thing. A call the model makes to its dead code runner writes no item and is not seen. A denied brain turn does not end the conversation: the next turn resumes the same Codex thread, which holds what was refused, under the same settings.
- The CORVUS server is marked as required. A CLI that cannot reach it, or is refused by it, ends at once with an error and makes no model call (seen live with a wrong token: HTTP 401, exit 1). Before, the model went on with no tools, nothing of it was in the stream, and the turn was recorded as a success. What the operator is shown is the end of the CLI's own error output, which is long and full of its internal names.
- A turn in which the model called tools and the CLI made none of the calls ends as an error, with the CLI's reason (a call it cancelled, as every call was before the tools of the CORVUS server were approved). A tool that answered with an error of its own was reached, and the turn stands; such an answer is now shown as failed, where it was shown as a success.
- A warning the CLI writes in its stream (a setting it did not take, a guide it cut short) is shown in the Assistant tab. A crow's is not shown anywhere.
- The CLI read only the first 32,768 bytes of the workspace guide (34,618 bytes); the limit is raised.
- The turns against `core` in the stack (Astra, `resume_brief` and `network_status`, a correct brief each time) were made from a test script with the new code, the last one through the brain's own loop, and none through the Assistant tab: the stack runs the old image until it is rebuilt.

## Local models

**Proven:** By unit test, the gate's rules for the operator's choice of host ports, the control app and `core`'s routes. Live in the Compose stack (2026-12-16, `f6dc248`): `core` reads `assistant-gate` over the control socket (inaccessible from `assistant`), and zero-prompt `keep_alive` load (`done_reason: "load"`, `response: ""`) and unload (`keep_alive: 0`, `done_reason: "unload"`) succeeded against the real `turboharness-local-llm-1` Ollama container with `qwen3:4b`.

**Browser checks.** [Chrome tests](../gui/tests/browser-controls.mjs) exercised port validation, opening, changing and closing the selection, reviewing and cancelling a restore that would reopen a port, confirming it, and changing and resetting keep-alive. These tests use simulated responses.

**Restore environment defaults.** [Chrome with a temporary backend](../core/tests/browser_auth.py) restored closed defaults through the built GUI, removed the override file and recorded one audit event. The test used a fixture model catalog, an in-process gate control app and a simulated firewall. [Gate tests](../core/tests/test_host_models.py) cover stale previews, damaged settings, restart, failed updates and rollback failures. Applying a restore to the live firewall remains unverified. No live host port was opened.

- The control socket needs the stack rebuilt (`docker compose up --build -d`): a stack from before it says so in the card and changes nothing.
- Seen in the stack on 2026-12-14, after a rebuild: `assistant-gate` makes the socket as root with mode 666 on the volume of the two, `core` (uid 10001) reads the firewall's state over it, the `assistant` container has no such mount, and the gate's loopback port answers 404 to the path that changes the choice. Reading only: no choice was sent over it.
- What the keep-alive relies on was read in Ollama's source on 2026-12-14 (`server/sched.go`): a loaded model keeps the time of the last request that named one, and a request with no prompt names it without generating. An Ollama that changes this would make the setting do nothing, or restart the count more often; neither is detected.
- Giving a model the time restarts its count once per load.
- An open port reaches whatever listens there on the operator's machine, not only a model server. `core` refuses ports below 1024 and more than eight; it cannot tell what a port serves.

## Build reproducibility

**Proven:** Base and lab images are pinned by digest, `core`'s dependencies by `uv.lock`, the CLIs and tool environments by version or archive digest. The rebuilt Compose stack at `f6dc248` (+ `core` GID `10001` fix) was started and exercised live on 2026-12-16 (control-socket UID/GID isolation `uid 10001:10001` allowed vs `uid 65534` `EACCES`, HTTP/MCP `401` auth checks, real `runner` plugin execution, real Ollama keep-alive, and live GOAD WireGuard traffic).

**Image selection.** [Compose](../compose.yaml) pins Ollama to the repository digest of the locally running container. The resolved Compose configuration matched that image. No rebuild or restart was needed to check the reference.

- [Image tests](../core/tests/test_image_pins.py) check SHA-256 references on external Compose images and base images in the core Dockerfile. Locally built images are excluded.
- GUI builds install dependencies from `gui/package-lock.json` with `npm ci`.
- `core`'s own Python dependencies are installed from the tracked `core/uv.lock` with `uv sync --frozen` (uv itself pinned to 0.13.15), and the Claude Code CLI is pinned to 2.1.332 instead of the `stable` channel.
- The other tool environments are pinned in `core/Dockerfile` (Impacket 0.13.1, certipy-ad 5.1.0, mitm6 0.3.0, the krbrelayx commit; Codex rust-v0.177.3 and the Antigravity CLI 1.5.30 by archive digest).
- Rebuilds can vary. Debian packages track the distribution, separate Python tool environments leave some transitive dependencies unlocked, and the installer script downloaded during the build has no content digest. Pinning the CLI version alone does not verify that script.
- Built and started on 2026-12-14, every service up and both gates healthy, with no job run since: the `assistant-gate` image of its own (`nftables` and `iproute2` on the base image, no tools), the `runner` image taking the locked environment from the base stage, and the Compose changes of the same day (every service without capabilities it does not need and with `no-new-privileges`, `local-llm` on a network of its own).

## No independent audit

The enforcement the README describes is tested in this repository but has not been reviewed by a third party.
