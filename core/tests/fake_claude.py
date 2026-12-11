"""Stands in for the `claude` binary in tests: reads the message on stdin, prints stream-json lines."""
import json
import os
import sys
import time

args = sys.argv[1:]
prompt = sys.stdin.read()
session = args[args.index("--resume") + 1] if "--resume" in args else "11111111-1111-4111-8111-111111111111"


def out(line):
    print(json.dumps(line), flush=True)


out({"type": "system", "subtype": "init", "session_id": session, "mcp_servers": [{"name": "turboharness", "status": "connected"}]})
if prompt == "slow":
    time.sleep(60)
if prompt == "stream":
    def piece(event):
        out({"type": "stream_event", "event": event, "session_id": session, "parent_tool_use_id": None})

    piece({"type": "message_start", "message": {"role": "assistant", "content": []}})
    piece({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})
    piece({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "not shown"}})
    piece({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Three hosts"}})
    piece({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": " answered."}})
    time.sleep(2)
    out({"type": "assistant", "message": {"content": [{"type": "text", "text": "Three hosts answered."}]}})
    piece({"type": "content_block_stop", "index": 0})
    out({"type": "result", "subtype": "success", "is_error": False, "result": "Three hosts answered.", "session_id": session, "num_turns": 1})
    sys.exit(0)
if prompt == "crash":
    print("Login expired. Run /login.", file=sys.stderr)
    sys.exit(3)
if prompt == "budget":
    out({"type": "result", "subtype": "error_max_turns", "is_error": True, "errors": ["too many turns"], "session_id": session})
    sys.exit(1)
out({"type": "assistant", "message": {"content": [
    {"type": "text", "text": f"heard: {prompt} | resumed={'--resume' in args} | key={'ANTHROPIC_API_KEY' in os.environ}"},
    {"type": "tool_use", "id": "toolu_1", "name": "mcp__turboharness__propose_scan", "input": {"targets": ["10.2.10.0/24"]}},
]}})
out({"type": "user", "message": {"content": [
    {"type": "tool_result", "tool_use_id": "toolu_1", "content": [{"type": "text", "text": "plan p-1 created"}]},
]}})
print("not json, ignored")
out({"type": "assistant", "message": {"content": [{"type": "text", "text": "Plan p-1 is waiting for your approval."}]}})
out({"type": "result", "subtype": "success", "is_error": False, "result": "Plan p-1 is waiting for your approval.",
     "session_id": session, "num_turns": 2, "duration_ms": 1200, "total_cost_usd": 0.01})
