#!/usr/bin/env python3
"""PreToolUse guard for the operator workspace.

Keeps the assistant on the harness's own rails: no container control, no calls
to the operator-only API, no scanners run by hand.  This is a tripwire with a
clear explanation, not the security boundary.  The boundary is the harness
itself (operator passphrase, scope policy, typed tools) and running the
assistant where it has no access to the container engine.

Reads the hook payload on stdin.  Prints a deny decision, or nothing to allow.
Any failure to understand the payload denies.
"""

import json
import re
import sys

RULES = [
    (
        r"\b(docker|docker-compose|podman|nerdctl|kubectl|wsl|wsl\.exe)\b",
        "Container and VM control is the operator's job. Ask the operator to run it.",
    ),
    (
        r"(127\.0\.0\.1|localhost|\[::1\]|0\.0\.0\.0)(:\d+)?/api/",
        "The harness HTTP API is for the operator's GUI. Use the turboharness MCP tools; "
        "approvals, uploads and the kill switch are the operator's alone.",
    ),
    (
        r"operator\.auth|th-data|setup[ _-]?token",
        "Operator credentials are off limits.",
    ),
    (
        r"\b(nmap|masscan|naabu|rustscan|zmap|nxc|netexec|crackmapexec|cme)(\.exe)?\b",
        "Do not run scanners directly. Create a plan with the turboharness playbook tools "
        "so scope is enforced and the run is logged.",
    ),
]


def deny(reason: str) -> None:
    print(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": f"TurboHarness guard: {reason}",
                }
            }
        )
    )
    sys.exit(0)


def main() -> None:
    try:
        payload = json.load(sys.stdin)
        tool = payload["tool_name"]
        tool_input = payload.get("tool_input") or {}
    except Exception:
        print("TurboHarness guard: unreadable hook payload, denying.", file=sys.stderr)
        sys.exit(2)

    if tool in ("Bash", "PowerShell"):
        text = str(tool_input.get("command", ""))
    elif tool in ("WebFetch", "Fetch"):
        text = str(tool_input.get("url", ""))
    else:
        return

    for pattern, reason in RULES:
        if re.search(pattern, text, re.IGNORECASE):
            deny(reason)


if __name__ == "__main__":
    main()
