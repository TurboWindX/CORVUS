# CORVUS test plan for trustworthy results

Proposed work, originally drafted against `1138c75` (2026-12-15) and updated against `f6dc248` (2026-12-16). No new lab runs are claimed here.

**Start with one question. Can an operator tell the difference between “nothing matched” and “the tool couldn't check”?** A successful exit, a valid response and an empty list can all occur together when a read failed. Test that distinction first. Then use the same expected results to compare a real service with the saved examples.

## Implementation status · 2026-12-16

These tests use synthetic data. The live service in T05 is a local instance of core with an inert runner. No test here contacts an external provider or remote file server.

| Case | Implemented and exercised | Still unverified |
| --- | --- | --- |
| T01 | [Local inventory](../core/tests/test_read_completeness.py) through the plan engine, SQLite reload and evidence log. [GUI summaries](../gui/src/plansummary.test.ts) distinguish failed, partial, ambiguous and verified empty results. Existing tests now check an ambiguous empty result, a truncated listing and a check held back by policy. | Complete per-tool fixture matrices. Explicit success, denial, timeout, interruption and malformed-output cases currently use a test-only producer. |
| T02 | [Reviewed manifest](../core/tests/fixtures/inventory.json) shared with T01. Two same-named files in different directories, a Unicode path and an empty file round-trip through the encrypted depot and authenticated download API. Wrong digests, missing paths and stale expectations fail comparison. | Windows and Samba reads, permissions, and host-specific differences. Local disk tests cannot certify those. |
| T03 | [Loopback transfer](../core/tests/test_transfer_process.py) and [isolated containers](../core/tests/transfer_containers.py) verify five file sizes, interrupted and corrupt streams, cleanup, authenticated downloads and quota after restart. Docker also exercises real disk exhaustion. | An inert producer serves the files. Production runner retention, remote filesystems and a full Compose restart remain unverified. |
| T04 | [Shutdown and restart](../core/tests/test_shutdown_process.py) and [isolated containers](../core/tests/shutdown_containers.py) exercise interrupted cancellation, a failed retry, child exit and separate engagement records. [Audit recovery](../core/tests/test_audit_process.py) checks one charge and completion across crashes on either side of the audit append. | A test HTTP service owns the sleeper. The production runner's job registry, whole-stack restart and simultaneous loss of both containers remain unverified. |
| T05 | [Loopback HTTP](../core/tests/test_auth_loopback.py) covers simulated expiry, MCP token rotation, revocation and restart in a fresh process. [Headless Chrome](../gui/tests/browser-auth.mjs) covers first setup, login, delayed logout, Back and a revoked session with a stalled auth refresh. [Session tests](../gui/src/session.test.ts) cover late responses from a previous login. | The browser test uses server-side revocation. Clock expiry and restart are verified separately at the HTTP boundary. Other browser engines remain untested. |
| T12 | [Process environment test](../core/tests/test_provider_isolation.py) runs inert Python children with provider environments on success, nonzero exit and termination. Checks marker names, stderr, logs and files in the temporary workspace. | Actual vendor CLI behavior and failure before process creation. |

## Coverage at baseline `f6dc248`

| Existing coverage | What remains uncertain |
| --- | --- |
| [CI](../.github/workflows/ci.yml) runs pytest, static checks, Vitest (12 test files) and a GUI build. The repository has 144 Python test modules named `test_*.py`, including 15 ending in `_e2e.py`, plus unit guardrails in [review guardrails](../core/tests/test_review_guardrails.py), [Linux shutdown](../core/tests/test_shutdown_linux.py) and [provider isolation](../core/tests/test_provider_isolation.py). | The workflow does not build and exercise the complete Compose stack. [FakeRunner](../core/tests/conftest.py) supplies many results. Unit guardrails do not substitute for live container, network or browser proof. |
| [Failure replay](../core/tests/test_failure_fixtures.py) uses 17 captured JSON files. [Tool usage tests](../core/tests/test_tool_usage.py) check a saved inventory of supported options. | Neither check proves that the current image produces the expected result on a successful read. |
| [Web tests](../core/tests/test_web_e2e.py) include a real loopback HTTP server. [File transfer tests](../core/tests/test_runner_files.py) mock the transport. [Classification tests](../core/tests/test_shareclass.py) use an in-memory tree. | The real network, filesystem and application can disagree about completed work. |
| There are separate [stack checks](../core/scripts/e2e_stack.py), [VPN checks](../lab/vpn/selftest.sh) and [documented lab results](known-gaps.md). | A historical run establishes behavior for that build and environment. Record which revision each new run actually exercised. |

## P0 · First changes I would implement

Each item is independently testable. The IDs below are proposed test cases.

### T01 · Distinguish complete, empty, partial and failed reads

**No host required.** [Execution status](../core/src/turboharness/models.py#L21) tracks the job lifecycle. [ReadOutcome](../core/src/turboharness/playbooks/acting.py) describes the quality of the data. A finished step can have a partial result. For classified reads, `StepState.result.completeness` and the `step_finished` evidence payload contain the same `state` and `reason`.

| State | Meaning | Counts toward completed checks |
| --- | --- | --- |
| `complete` | Producer confirmed the read, including a verified zero-match read | Yes |
| `partial` | Interrupted or truncated output | No |
| `failed` | Denial or timeout with no usable result | No |
| `unverified` | Ambiguous empty result, unrecognized output or no check performed | No |

Missing metadata means the producer has no classification. Existing records and unclassified tools retain their previous behavior. The change does not recalculate historical coverage. New results with reported truncation, an ambiguous empty indication or an untested indication receive a qualification automatically.

Extend [failure replay](../core/tests/test_failure_fixtures.py) and [runner tests](../core/tests/test_runner_hygiene.py) with reviewed, offline examples for `shareclass`/`snaffle`, `nxc` SMB/LDAP reads and `certipy`. Keep the expected results independent of the parser. Assert the stored result, evidence summary and operator-visible status.

| Fixture with a known answer | Required result |
| --- | --- |
| Two matching records and one unrelated record | Exactly the two expected IDs and values, each once |
| Read succeeds and nothing matches | Complete, zero matches |
| Access denied or timeout with no usable data, including exit code zero | Failed or unavailable, with a reason. Never report a clean result |
| One record returns before the stream breaks | Explicitly incomplete. Any retained row carries that qualification |
| Unsupported format, truncated document or warning-only output | Report uncertainty or failure. Never infer success from an empty parse |

For each tool family, record which cases apply and why. Use synthetic or sanitized captured output for sensitive workflows. Include producer version, exit status and separate output streams. A replay proves interpretation of those bytes only.

### T02 · Compare real file semantics against a manifest

**One disposable Windows file server plus the existing Samba lab.** [Known gaps](known-gaps.md#share-classification) report Samba testing and one NFS implementation. Windows behavior remains unverified. This is the first VM I would add.

Reuse the [expected classifications](../lab/snaffle/EXPECTED.md) and [existing comparison](../lab/snaffle/compare.py). That comparison deliberately omits file size and timestamps. Add a separate manifest for byte integrity so a correct classification cannot hide a short transfer.

- Publish the same small, read-only synthetic dataset on both servers. Include an empty file, a Unicode name, duplicate basenames in different directories, one unavailable directory and a harmless marker file.
- Prepare expected relative paths, sizes, SHA-256 digests and read permissions from the fixture source. Independently verify the server permissions before scoring.
- Compare reported matches to the expected rows. For files intentionally transferred, compare downloaded names, sizes and digests to the manifest. Require explicit denial for the unavailable directory and no accidental merging by basename. Remove one fixture and repeat. Historical evidence must remain distinguishable from current results.
- Record differences per server. A failed fixture setup invalidates the run. No production data, domain controller or external network is needed.

### T03 · Verify the full file transfer and cleanup path

**Fresh core and runner containers, real temporary volumes, no external host.** Extend the scenarios in [runner files](../core/tests/test_runner_files.py) and [API files](../core/tests/test_api_files.py) with an inert fixture producer. Transfer zero bytes, one byte either side of a chunk boundary, and a multi-chunk file. Interrupt a transfer and repeat with a full destination volume.

Pass when a successful download matches the source digest, an incomplete file cannot be downloaded as complete, quota totals agree after restart, and temporary files are removed or a cleanup error is visible.

Run from the repository root with the core Python environment active.

```sh
python -m pytest -q core/tests/test_transfer_process.py
python core/tests/transfer_containers.py
```

Both checks use [generated bytes](../core/tests/transfer_fixture.py) and real loopback HTTP from producer to core. The writer exits before a second process reopens the stored data. Both processes use the authenticated ASGI download route and compare the quota with the sealed files on disk. The default pytest run needs no Docker daemon.

The second command requires local Linux images `turboharness-core:latest` and `turboharness-runner:latest`. It prints the fixture hash and image IDs, mounts current core source read-only, shares only isolated loopback and removes both containers on exit. It checks the normal disk reserve first. Only inside the fixture, it then sets the reserve to zero so the plaintext fits the 1 MiB temporary filesystem and encryption overhead triggers `ENOSPC`.

<details>
<summary>T03 · Real process evidence · 2026-12-16 · Passed</summary>

Windows loopback and Docker 29.2.0 with Linux containers ran the working tree based on `f6dc248`. The container run used the following SHA-256 identifiers.

| Input | SHA-256 |
| --- | --- |
| Fixture | `a5e6f5e89f626ccee46b60f015ffeb96c405d52493091589e2c0ac258feef275` |
| Core image | `d79df4d53fd29ba967a55a7dc8b3643efc454dcd430eb871aaf242b572a61b08` |
| Runner image | `e5e46c194df5ba5b85bb7f33f336eb6ad9dd695952dd5bb4fecd8eacdb810a1d` |

All five downloads matched before and after restart. The interrupted and corrupted files produced no committed items. Quota matched sealed bytes on disk. The bounded write raised the expected `ENOSPC`. No partial files, producer files or outstanding reservations remained. Both temporary containers were removed.

</details>

### T04 · Prove isolation and emergency stop across process restarts

**Disposable Linux stack and two synthetic engagements.** Build on [guardrail tests](../core/tests/test_review_guardrails.py) and [Linux shutdown tests](../core/tests/test_shutdown_linux.py). Use a harmless waiting job. Interrupt shutdown, restart, retry and switch engagements only after cleanup.

Require a persistent stop state, no surviving child or newly admitted job, and no cross-engagement records. Separately interrupt a worker completion on either side of the audit append. After recovery require one charge, one completion event and a passing [independent log check](../core/scripts/verify_evidence.py). Check the expected event count too. A valid chain alone cannot prove a missing event was written.

Run from the repository root with the core Python environment active. The second command uses the same local Linux images and isolated network as T03.

```sh
python -m pytest -q core/tests/test_shutdown_guardrails.py core/tests/test_shutdown_process.py core/tests/test_audit_process.py
python core/tests/shutdown_containers.py
```

The [fixture](../core/tests/shutdown_fixture.py) starts one sleeping child. The test terminates the first core process only after the runner receives its cancellation request. The second core process gets HTTP 503 on retry. The third checks persisted errors, retries successfully, confirms child exit, repeats cancellation with zero children and switches to a second engagement. The fourth verifies the active engagement and switches back. Every process logs in through the ASGI API. Cancellation travels over real loopback HTTP.

<details>
<summary>T04 · Real process evidence · 2026-12-16 · Passed</summary>

Windows loopback and Linux containers ran the working tree based on `f6dc248` with fixture SHA-256 `6a74338ffcf0c939fc55f522af39cf9689c148e8f04bb03af3fffb9864555624`. Docker used the image IDs recorded under T03 and mounted current source read-only.

Both restarts with outstanding cleanup denied release, approval, reset and switching. The original pending plan stayed pending. After successful retry the child had exited, the second engagement contained no plans from the first, and each evidence log contained only its own marker. The original kill switch stayed engaged after switching back. Both containers were removed.

The separate [Linux SIGTERM test](../core/tests/test_shutdown_linux.py) passed with Uvicorn 0.56.0 for both dual-server entry points using inert applications. The audit crash tests passed before and after the append.

</details>

### T05 · Test authentication from an actual client

**Built GUI, browser, core and a minimal MCP client on loopback.** [API tests](../core/tests/test_mcp_client_token.py) cover token lifecycle. [Screenshot capture](../gui/screenshots/capture.mjs) serves invented responses. Use a dedicated headless Playwright job against a live core for first setup, login, expiry, logout, token replacement, revocation and restart.

Require no private data before login or after logout, including browser Back and delayed responses. A GUI session alone cannot authorize MCP. Recheck access with an existing session ID after revocation. Require a fresh authenticated request to succeed and no token in exported logs.

**Reproduce the browser check.** With the existing Python dev environment and GUI dependencies installed, run `npx playwright install chromium --only-shell` in `gui/` once. Then run `python -m pytest -q tests/browser_auth.py` in `core/` using its virtual environment. If Chrome is already installed, set `CORVUS_TEST_BROWSER=chrome` instead of installing Chromium. The [test launcher](../core/tests/browser_auth.py) builds into a temporary directory and serves only on loopback. It uses a new browser profile, disposable engagement and generated setup token. CI invokes this test separately because it needs Node, Playwright and a browser.

The browser check delays real requests without substituting responses. The private view must disappear on logout before the server replies and on the first private `401` before the next `/api/auth` response. A server revocation error must leave the local session closed and warn the operator. An old response must never clear a newer session.

## P1 · Next integration cases

| ID | Real asset needed | Test and acceptance criteria |
| --- | --- | --- |
| T06 · Image compatibility | Fresh release images only | Compare installed versions and benign version/help output with the saved inventory. Flag missing executables and unreviewed changes. Record image digests. Keep the normal test job independent of downloads. |
| T07 · HTTPS and result integrity | Local HTTPS fixture and test CA | Extend existing loopback coverage with expired and mismatched certificates, slow bodies and interrupted responses. Require accurate error categories and no partial body presented as complete. Verify received request counts independently at the fixture. |
| T08 · DNS and network isolation | Isolated Linux network, controlled resolver and local test endpoint | Use unique synthetic names. Check both the expected answer and resolver logs during normal operation, interruption and recovery, specifically testing the hypothesis that a tunnel drop falls back to Docker's embedded `127.0.0.11` resolver. Fail on unexpected egress or fallback. Report IPv4 and IPv6 separately. See [VPN gaps](known-gaps.md#vpn-edge-cases). |
| T09 · Directory imports | No live directory required | Import a sanitized export with a known object and relationship manifest, then a second revision with a rename, deletion and duplicate ID. Check identity, counts, stale data and explicit malformed-input errors. Start from [directory tests](../core/tests/test_directory.py). |
| T10 · Local model lifecycle | Real Ollama instance with a small preloaded model | Compare the GUI with the service's own load and expiry state before and after keep-alive, service restart and unavailability. Check that no prompt is generated by keep-alive. See [local model gaps](known-gaps.md#local-models). |
| T11 · Windows host status | Disposable Hyper-V host and guest | Compare the host's independently observed state with the report consumed by [core](../core/tests/test_vantage_report.py) and the Network tab. Cover stale, missing and malformed reports. Unknown status must never appear as confirmed protection. |
| T12 · Child process privacy | Local inert executable, no provider account | Extend [provider isolation](../core/tests/test_provider_isolation.py) with a real child process reporting only synthetic marker names. Check unrelated markers never arrive, including on startup failure and cancellation. Verify logs and leftover files contain no marker values. |
| T13 · Crow & prompt-injection fence (real process boundary) | Live `core` and `assistant` processes over `/mcp` with a crow bearer token and adversarial fixture text | Unit tests ([crow fence tests](../core/tests/test_crow_fence.py)) already verify in-process rules; this case verifies the real HTTP `/mcp` middleware + live worker loop boundary. Feed adversarial target/plugin text containing instruction injection and forged `<<data:...>>` markers, and require nonce framing on the wire, refusal at the HTTP boundary (`PlanDoor` / `NEVER_BUILT_IN`), `crow:<name>` audit attribution, and real worker termination on one refusal. |
| T14 · Container privilege & pivot teardown (real kernel boundary) | Disposable Compose `gate`, `pivot-ssh` and `runner` stack | Unit tests mock `chmod`/`stat` and FastAPI lifespan; this case verifies real Linux kernel enforcement. Inside the live `gate` container, verify `uid 65534` (`ligolo-proxy`) receives `EACCES` on `/run/corvus-gate/ctl.sock`. Verify `pivot-ssh` leaves zero files in `/dev/shm` after disconnect and `SIGTERM`, and that kill-switch removes real TUN interfaces and relay listeners. See [pivoting gaps](known-gaps.md#pivoting). |
| T15 · Lockout governor persistence & concurrency (real container boundary) | Fresh `runner` container with a persistent SQLite ledger volume and local mock target | Unit tests use fakes and injected clocks; this case verifies real concurrent jobs and container restart persistence against the ledger volume. Dispatch concurrent acting/spray jobs against one account and restart `runner`. Require total counted attempts to respect the reserved safety margin (`limit.threshold - MARGIN`, see [lockout.py](../core/src/turboharness/lockout.py#L447)), never allowing that protection to regress across concurrency or restart. See [account lockout gaps](known-gaps.md#account-lockout). |
| T16 · Plugin trust & tamper detection (real container boundary) | Fresh `core` and `runner` containers with a real bind-mounted plugin volume | Unit tests exercise in-process loaders and mock subprocesses; this case verifies the real two-container handoff and OS subprocess execution. Approve a plugin plan in `core`, modify a mounted plugin file before execution, and require `runner` to refuse on digest mismatch. On a valid run, verify real subprocess stdout/stderr scrubs `secret_env` and caps runaway pipe output without OOM. See [plugin gaps](known-gaps.md#plugins). |

## When to run and what to retain

- **Every pull request** — T01, T09, T12 and the loopback portions of T03, T04, T05 and T07. Keep these deterministic and offline.
- **On image changes and nightly** — T03–T07 and T13–T16 against disposable builds. Run T08 only on an isolated network worker.
- **Before release or after relevant platform changes** — T02, T08, T10 and T11. Add a second NFS implementation once the Windows comparison is repeatable.

For each run, record the case ID, commit, image digest or tool version, OS, fixture revision, expected result, observed difference, cleanup outcome and a link to sanitized evidence. Label the evidence **simulation**, **captured replay**, **real process** or **live service**. Keep real credentials, private files and raw customer logs out of fixtures and CI artifacts.

Report **passed**, **failed**, **blocked** and **skipped** separately. A missing VM is blocked. An intentionally excluded platform is skipped. A mismatch on a verified fixture fails. If a release-critical case is blocked, list exactly which behavior remains unverified.

**First milestone** — T01 and T02 share one manifest. In separate copies of the expected results, change one digest and remove one row. Each comparison must fail for the right reason. Require two clean runs against the original manifest.
