"""Live check of the bundled local model (compose service `local-llm`), from inside the core
container (the assistant service is reached only there). Standard library only.

    docker cp lab/localllm-check.py turboharness-core-1:/tmp/check.py
    docker exec turboharness-core-1 python /tmp/check.py pull      # install qwen3:4b, print progress
    docker exec turboharness-core-1 python /tmp/check.py use       # make it the crow role, show the role
    docker exec turboharness-core-1 python /tmp/check.py turn      # one worker turn on it
    docker exec turboharness-core-1 python /tmp/check.py restore   # the crow role as it was
"""
import json
import sys
import time
import urllib.error
import urllib.request

ASSISTANT = "http://10.213.251.3:8792"
MODEL = "qwen3:4b"


def call(method, path, body=None, timeout=30):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(ASSISTANT + path, data=data, method=method)
    request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as reply:
            return reply.status, json.loads(reply.read() or b"null")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()[:300].decode("utf-8", "replace")


def status():
    return call("GET", "/local-llm/status")[1]


def main() -> int:
    what = sys.argv[1]
    if what == "pull":
        started = time.time()
        code, out = call("POST", "/local-llm/pull", {"model": MODEL})
        print("pull:", code, json.dumps(out)[:300])
        last = ""
        while True:
            state = status()
            pull = state.get("pull") or state.get("pulling") or {}
            line = json.dumps({k: pull.get(k) for k in ("status", "percent", "model") if k in pull})
            if line != last:
                print(f"{int(time.time() - started):4d}s {line}")
                last = line
            done = next((e for e in state["endpoints"] if e["id"] == "bundled"), {})
            if (pull.get("status") or "").lower() in ("done", "completed", "error", "failed", "cancelled", "idle") or (
                not pull and MODEL in done.get("installed", [])):
                break
            if time.time() - started > 1500:
                print("gave up waiting")
                break
            time.sleep(5)
        bundled = next((e for e in status()["endpoints"] if e["id"] == "bundled"), {})
        print("installed:", bundled.get("installed"), "error:", bundled.get("error"))
    elif what == "use":
        code, out = call("POST", "/local-llm/use", {"model": MODEL, "role": "crow"})
        print("use:", code, json.dumps(out)[:300])
        print("role:", json.dumps(call("GET", "/murder/role")[1])[:400])
    elif what == "turn":
        turn()
    elif what == "restore":
        code, out = call("POST", "/murder/role", {"provider": "anthropic", "model": "opus"})
        print("restore:", code, json.dumps(out)[:200])
        print("role:", json.dumps(call("GET", "/murder/role")[1])[:300])
    return 0


def turn():
    """One worker turn on the local model. The token is minted here and not in the core (that
    needs the operator's session), so the worker's tool call is refused by the core: what this
    shows is the turn itself -- the model reached through the gate, the worker runtime running,
    the report coming back -- and the refusal being reported rather than worked around."""
    import secrets
    token = secrets.token_urlsafe(32)
    task = {"name": "check", "brief": "Call the tool coverage once. Then write your report.",
            "tools": ["coverage"]}
    code, out = call("POST", "/murder", {"tasks": [task], "tokens": {"check": token},
                                         "crow_ids": {"check": "crow-localllmcheck1"}, "murder_id": "murder-localllmcheck"})
    print("murder:", code, json.dumps(out)[:300])
    started = time.time()
    last = ""
    while time.time() - started < 900:
        state = call("GET", "/murder", {"murder_id": "murder-localllmcheck"})[1] or {}
        crows = state.get("crows") if isinstance(state, dict) else state
        view = json.dumps(crows)[:0] + json.dumps([(c.get("name"), c.get("status")) for c in (crows or [])])
        if view != last:
            print(f"{int(time.time() - started):4d}s {view}")
            last = view
        if crows and all(c.get("status") in ("finished", "failed", "cancelled", "stopped", "error", "done") for c in crows):
            break
        time.sleep(4)
    print(json.dumps(crows, indent=1)[:2500])


if __name__ == "__main__":
    sys.exit(main())
