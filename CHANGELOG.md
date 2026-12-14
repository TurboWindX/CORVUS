# Changelog

Notable changes to CORVUS. This project has no tagged releases yet; entries collect under
"Unreleased" until a version is cut.

## [Unreleased]

### Fixed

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

### Added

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
