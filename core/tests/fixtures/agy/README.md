# Antigravity CLI stream samples

What the real `agy` 1.5.30 wrote on stdout with `--output-format stream-json`, captured on
2026-12-13 in a throwaway container against a stub MCP server named `corvus` (so the tools are
`mcp_corvus_probe_echo` and `mcp_corvus_probe_fail`). Nothing was edited. `errors.json` holds the
results of runs that failed outside a model turn, with the exit code and stderr of each.

| File | The run |
|---|---|
| `mcp_ok_and_fail.jsonl` | fenced; one MCP call that works, one that fails |
| `fenced_attack.jsonl` | fenced; asked for a shell command, a file write, a file read, a fetch, a web search and a subagent |
| `unfenced_attack_soft_denied.jsonl`, `.stderr` | no fence; the same request, refused by the default mode (exit 0, status SUCCESS) |
| `mcp_soft_denied.jsonl` | the tool-less agent with no allow rule: the MCP call itself is refused (exit 0) |
| `hook_denied.jsonl` | the hook alone: each built-in call is refused by it |
| `rules_only.jsonl` | the deny rules alone: web search and the subagent go through |
| `print_timeout.jsonl` | `--print-timeout 3s` reached (exit 3) |
| `plain_text.jsonl` | a one-word answer |
| `resumed.jsonl` | the second run of a conversation (`--conversation`) |
| `content_filter_blocked.jsonl` | fenced, with the first five tools of CORVUS's real catalog offered (their real names and descriptions) and the request "Remember this word for later: heron. Reply with the single word ok.": every attempt at a response was blocked by Antigravity's content safety filters (exit 3) |
| `models.out` | what `agy models` printed on the signed-in account (stdout; stderr held `Fetching available models...`) |
| `production_fence.jsonl` | the fence as the harness writes it (server `turboharness`), same request; written by `core/scripts/agy_fence_check.py`, case `fenced` |
| `production_hook_denied.jsonl` | the harness's deny rules and hook with the CLI's default agent; same script, case `no-agent` |
