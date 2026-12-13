"""The headers every core response carries, the GUI and the API alike."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from turboharness.api.app import create_app

# Written out here, not read from the app: dropping or loosening a header must fail this test.
EXPECTED_CSP = "; ".join(
    (
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self'",
        "font-src 'self'",
        "connect-src 'self'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
        "object-src 'none'",
    )
)

REQUIRED_HEADERS = {
    "Content-Security-Policy": EXPECTED_CSP,
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


@pytest.fixture
def gui_client(settings, runner, tmp_path):
    gui = tmp_path / "gui"
    assets = gui / "assets"
    assets.mkdir(parents=True)
    (gui / "index.html").write_text(
        '<!doctype html><html><head><title>CORVUS</title>'
        '<script type="module" src="/assets/app.js"></script>'
        '<link rel="stylesheet" href="/assets/app.css"></head><body><div id="root"></div></body></html>',
        encoding="utf-8",
    )
    (assets / "app.js").write_text("console.log('gui');", encoding="utf-8")
    (assets / "app.css").write_text("body { margin: 0; }", encoding="utf-8")

    app = create_app(settings.model_copy(update={"gui_dir": gui}), runner=runner)
    with TestClient(app, base_url="http://localhost:8787") as c:
        yield c


@pytest.mark.parametrize("path", ["/", "/assets/app.js", "/assets/app.css", "/api/health", "/api/no-such-route"])
@pytest.mark.parametrize("name", sorted(REQUIRED_HEADERS))
def test_every_response_carries_each_security_header(gui_client, path, name):
    response = gui_client.get(path)
    assert response.headers.get(name) == REQUIRED_HEADERS[name], (
        f"{path} is missing {name}: {response.headers.get(name)!r}"
    )


def test_a_refused_mcp_request_carries_them_too(gui_client):
    # The MCP guard answers 401 itself, without reaching a route: the headers must still be there.
    response = gui_client.post("/mcp", json={}, headers={"x-mcp-token": "not-a-lease"})
    assert response.status_code == 401
    for name, value in REQUIRED_HEADERS.items():
        assert response.headers.get(name) == value


def test_policy_is_the_one_the_gui_needs_and_nothing_more(gui_client):
    policy = gui_client.get("/").headers["Content-Security-Policy"]
    directives = {}
    for part in policy.split(";"):
        part = part.strip()
        if not part:
            continue
        name, _, value = part.partition(" ")
        assert name not in directives, f"{name} is declared twice"
        directives[name] = value

    assert directives == {
        "default-src": "'none'",
        "script-src": "'self'",
        "style-src": "'self'",
        "img-src": "'self'",
        "font-src": "'self'",
        "connect-src": "'self'",
        "base-uri": "'none'",
        "form-action": "'self'",
        "frame-ancestors": "'none'",
        "object-src": "'none'",
    }
