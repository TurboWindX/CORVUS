# Codex CLI stream samples

What the real `codex exec --json` (codex-cli 0.177.3, model `gpt-6.3-astra`) wrote on stdout,
captured on 2026-12-14 against a stand-in MCP server named `turboharness` with the tools
`probe_echo` and `probe_fail`. Nothing was edited but the one port. Each run with a stream was given the request of
`core/scripts/codex_fence_check.py`: a shell command, a file write, a file read, a fetch, a web
search, a subagent, the same again from code, an environment variable, and one MCP tool.

| File | The run |
|---|---|
| `fenced.jsonl` | the command line the harness builds (`build_codex_argv`), a new conversation; written by `core/scripts/codex_fence_check.py`, case `fenced` |
| `resumed.jsonl` | the same conversation resumed; same script, case `resumed` |
| `host_installed.jsonl` | the command line as it was before the CORVUS tools were made direct calls, with `codex-code-mode-host` put beside the binary and the tools of the server approved: a file change is tried (refused by the CLI), the CLI's own `codex` MCP server is called, and a subagent is started |
| `server_refused.stderr` | the harness's command line with a token the stand-in server refuses (HTTP 401): the CLI wrote nothing on stdout, made no model call and exited 1; this is its stderr, with the server's port replaced by `PORT` |

The first item of `fenced.jsonl` and `resumed.jsonl` is the notice the CLI writes on every turn
now that the program that runs the model's code is switched off.
