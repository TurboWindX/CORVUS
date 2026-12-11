from __future__ import annotations

import asyncio
import sys
from pathlib import Path

from turboharness.assistant import Brain


def test_multi_thread_lifecycle_and_auto_titling(tmp_path: Path) -> None:
    brain = Brain(workspace=tmp_path / "ws", state_dir=tmp_path / "st")
    initial = brain.list_threads()
    assert len(initial["threads"]) == 1
    t1 = initial["active"]

    brain.emit({"kind": "user", "origin": "operator", "text": "Check open ports on 10.2.10.12"})
    brain._remember("sess-1")
    after_msg = brain.list_threads()
    assert after_msg["threads"][0]["title"] == "Check open ports on 10.2.10.12"
    assert after_msg["threads"][0]["message_count"] == 1

    # Create second thread; first stays persisted
    created = brain.create_thread("KEV advisory review")
    t2 = created["active"]
    assert t2 != t1
    assert len(created["threads"]) == 2
    assert brain.session == ""
    assert brain.events == []

    brain.emit({"kind": "user", "origin": "operator", "text": "Triage Apache KEV"})
    brain.update_thread(t2, pinned=True)

    # Switch back to t1 -> events and session restore cleanly
    switched = brain.select_thread(t1)
    assert switched["active"] == t1
    assert brain.session == "sess-1"
    assert len(brain.events) == 1
    assert brain.events[0]["text"] == "Check open ports on 10.2.10.12"

    # Pinned thread sorts first
    assert switched["threads"][0]["id"] == t2
    assert switched["threads"][0]["pinned"] is True

    # Delete active thread switches cleanly to remaining thread
    after_del = brain.delete_thread(t1)
    assert after_del["active"] == t2
    assert len(after_del["threads"]) == 1

    # Reload from disk preserves thread index and messages
    reloaded = Brain(workspace=tmp_path / "ws", state_dir=tmp_path / "st")
    assert reloaded.active_thread_id == t2
    assert len(reloaded.events) == 1


def test_side_question_does_not_mutate_active_thread(tmp_path: Path) -> None:
    fake = str(Path(__file__).parent / "fake_claude.py")
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".mcp.json").write_text('{"mcpServers":{}}', encoding="utf-8")

    class FakeBrain(Brain):
        def command(self):
            return [sys.executable, fake, *super().command()[1:]]

    brain = FakeBrain(workspace=ws, state_dir=tmp_path / "st")
    brain._remember("main-session-123")
    before_events = list(brain.events)

    res = asyncio.run(brain.side_question("Quick question about CWE-269"))
    assert res["ok"] is True, res
    assert "resumed=False" in res["text"]
    assert brain.session == "main-session-123"
    assert brain.events == before_events
    assert brain.usage["turns"] >= 1
