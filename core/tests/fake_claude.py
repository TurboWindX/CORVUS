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
if prompt.startswith("TASK"):
    # a crow (workers.py): two harness calls, the second creating a plan, then the report
    out({"type": "system", "subtype": "init", "session_id": session, "mcp_servers": [{"name": "turboharness", "status": "connected"}]})
    out({"type": "assistant", "message": {"content": [
        {"type": "text", "text": "Reading the host."},
        {"type": "tool_use", "id": "c1", "name": "mcp__turboharness__host_details", "input": {"address": "10.2.10.12"}}],
        "usage": {"input_tokens": 9000, "output_tokens": 40}}})
    out({"type": "user", "message": {"content": [
        {"type": "tool_result", "tool_use_id": "c1", "content": [{"type": "text", "text": json.dumps({"address": "10.2.10.12", "ports": [445]})}]}]}})
    out({"type": "assistant", "message": {"content": [
        {"type": "tool_use", "id": "c2", "name": "mcp__turboharness__recon_asrep",
         "input": {"domain_controller": "10.2.10.12", "domain": "corp.example"}}],
        "usage": {"input_tokens": 9500, "output_tokens": 60}}})
    out({"type": "user", "message": {"content": [
        {"type": "tool_result", "tool_use_id": "c2", "content": [{"type": "text", "text": json.dumps({"plan_id": "plan-crow1", "status": "pending_approval"})}]}]}})
    out({"type": "assistant", "message": {"content": [
        {"type": "text", "text": "REPORT\nDONE: yes\nPLANS: plan-crow1\nFOUND: SMB is open.\nNOT DONE: nothing"}],
        "usage": {"input_tokens": 9800, "output_tokens": 80}}})
    out({"type": "result", "subtype": "success", "is_error": False,
         "result": "REPORT\nDONE: yes\nPLANS: plan-crow1\nFOUND: SMB is open.\nNOT DONE: nothing",
         "session_id": session, "num_turns": 3})
    sys.exit(0)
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
