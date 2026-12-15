"""A model is a choice from what the provider offers, for the brain and for the crows.

Every endpoint here is a stand-in: no test asks a real provider, and the key is not a real one.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from test_api import client as core_client, sign_in
from turboharness import assistant, model_list
from turboharness.assistant import PROVIDERS, Brain, ModelError, ModelUnverified
from turboharness.augur.types import NetGuardConfig
from turboharness.workers import Murder

pytestmark = pytest.mark.real_models

KEY = "test-key-not-a-real-one"
PUBLIC, LOCAL = "93.184.216.34", "127.0.0.1"


def resolver(address: str):
    return lambda host, port: [(2, 1, 6, "", (address, port))]


class Endpoint:
    """A provider's endpoint: answers what a test gives it, and keeps what it was asked."""

    def __init__(self, answer=None, *, status: int = 200) -> None:
        self.answer = {"data": [{"id": "alpha-1"}, {"id": "beta-2"}]} if answer is None else answer
        self.status = status
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self.answer(request) if callable(self.answer) else self.answer
        if isinstance(answer, httpx.Response):
            return answer
        return httpx.Response(self.status, json=answer)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self)


def sign_in_codex(tmp_path, monkeypatch) -> None:
    codex_dir = tmp_path / "codex-home"
    codex_dir.mkdir(parents=True, exist_ok=True)
    (codex_dir / "auth.json").write_text(json.dumps({"tokens": {"access_token": "tok"}}), encoding="utf-8")
    monkeypatch.setenv("CODEX_HOME", str(codex_dir))


def brain_at(tmp_path, endpoint: Endpoint | None = None, *, address: str = PUBLIC, **kw) -> Brain:
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    brain = Brain(workspace=workspace, state_dir=tmp_path / "state", allow_third_party=True, **kw)
    if endpoint is not None:
        brain._models_transport = endpoint.transport
        brain._models_resolver = resolver(address)
    return brain


def fetch(kind: str, base: str, endpoint: Endpoint, *, token: str = KEY, address: str = PUBLIC, local: bool = False):
    return asyncio.run(model_list.fetch(
        kind, base, token, NetGuardConfig(allow_local=local), transport=endpoint.transport, resolver=resolver(address)))


# -- reading a list --------------------------------------------------------------------------

def test_the_shapes_a_list_comes_in_are_read_and_nothing_else_is_kept():
    assert model_list.parse_models({"data": [{"id": "gpt-x", "owned_by": "someone"}, {"id": "gpt-y"}]}) == [
        {"id": "gpt-x"}, {"id": "gpt-y"}]
    assert model_list.parse_models({"data": [{"id": "claude-opus-5-5", "display_name": "Claude Opus 5.5"}]}) == [
        {"id": "claude-opus-5-5", "label": "Claude Opus 5.5"}]
    assert model_list.parse_models({"models": [{"name": "qwen3:4b", "model": "qwen3:4b"}]}) == [{"id": "qwen3:4b"}]
    assert model_list.parse_models({"data": [{"id": "models/gemini-x"}]}) == [{"id": "gemini-x"}]
    assert model_list.parse_models(["one", "two", "one"]) == [{"id": "one"}, {"id": "two"}]
    # an id that is not made of a model id's characters is not a model, whatever else it is
    hostile = {"data": [{"id": "ok-1"}, {"id": "<script>alert(1)</script>"}, {"id": "two words"}, {"id": ""},
                        {"id": 7}, "x" * 201, None, {"id": "ok-2", "name": "Fine\x1b[31m name\n" + "z" * 200}]}
    kept = model_list.parse_models(hostile)
    assert [m["id"] for m in kept] == ["ok-1", "ok-2"]
    assert "\x1b" not in kept[1]["label"] and "\n" not in kept[1]["label"] and len(kept[1]["label"]) <= model_list.MAX_LABEL
    many = model_list.parse_models({"data": [{"id": f"m-{n}"} for n in range(model_list.MAX_MODELS + 50)]})
    assert len(many) == model_list.MAX_MODELS
    for not_a_list in ({"data": "no"}, {"error": "x"}, "text", 3, None):
        with pytest.raises(model_list.ModelListError):
            model_list.parse_models(not_a_list)


def test_each_kind_of_provider_is_asked_at_its_own_path():
    assert model_list.list_url("ollama", "http://host.docker.internal:11434/") == "http://host.docker.internal:11434/api/tags"
    assert model_list.list_url("v1_models", "https://openrouter.ai/api") == "https://openrouter.ai/api/v1/models"
    assert model_list.list_url("models", "https://api.openai.com/v1") == "https://api.openai.com/v1/models"
    assert (model_list.list_url("models", "https://generativelanguage.googleapis.com/v1beta/openai")
            == "https://generativelanguage.googleapis.com/v1beta/openai/models")
    assert model_list.list_url("anthropic", "https://api.anthropic.com") == "https://api.anthropic.com/v1/models?limit=1000"
    assert model_list.list_url("anthropic", "https://api.anthropic.com", after_id="a b").endswith("&after_id=a%20b")
    with pytest.raises(model_list.ModelListError):
        model_list.list_url("none", "https://example.test")


def test_a_list_is_asked_for_at_the_pinned_address_with_the_providers_own_header():
    endpoint = Endpoint()
    assert fetch("models", "https://api.example.test/v1", endpoint) == [{"id": "alpha-1"}, {"id": "beta-2"}]
    (request,) = endpoint.requests
    assert request.method == "GET" and request.url.host == PUBLIC and request.url.path == "/v1/models"
    assert request.headers["host"] == "api.example.test" and request.headers["authorization"] == f"Bearer {KEY}"
    assert request.extensions.get("sni_hostname") == "api.example.test"

    endpoint = Endpoint()
    fetch("anthropic", "https://api.example.test", endpoint)
    (request,) = endpoint.requests
    assert request.headers["x-api-key"] == KEY and "authorization" not in request.headers
    assert request.headers["anthropic-version"] == model_list.ANTHROPIC_VERSION

    endpoint = Endpoint({"models": [{"name": "qwen3:4b"}]})
    assert fetch("ollama", "http://localhost:11434", endpoint, token="", address=LOCAL, local=True) == [{"id": "qwen3:4b"}]
    assert "authorization" not in endpoint.requests[0].headers and endpoint.requests[0].url.path == "/api/tags"


def test_a_long_list_is_read_page_by_page_and_not_for_ever():
    pages = {"": {"data": [{"id": "a"}], "has_more": True, "last_id": "a"},
             "a": {"data": [{"id": "b"}, {"id": "a"}], "has_more": False, "last_id": "b"}}
    endpoint = Endpoint(lambda request: pages[request.url.params.get("after_id", "")])
    assert fetch("anthropic", "https://api.example.test", endpoint) == [{"id": "a"}, {"id": "b"}]
    assert len(endpoint.requests) == 2

    endless = Endpoint(lambda request: {"data": [{"id": f"m{len(endless.requests)}"}], "has_more": True,
                                        "last_id": f"m{len(endless.requests)}"})
    assert len(fetch("anthropic", "https://api.example.test", endless)) == model_list.MAX_PAGES
    # only Anthropic's list has pages: another endpoint saying has_more is not followed
    other = Endpoint({"data": [{"id": "a"}], "has_more": True, "last_id": "a"})
    fetch("models", "https://api.example.test/v1", other)
    assert len(other.requests) == 1


@pytest.mark.parametrize("answer, says", [
    (httpx.Response(401, json={"error": "no"}), "credentials were refused (HTTP 401)"),
    (httpx.Response(403), "credentials were refused (HTTP 403)"),
    (httpx.Response(404), "no model list here (HTTP 404)"),
    (httpx.Response(500), "no model list here (HTTP 500)"),
    (httpx.Response(302, headers={"location": "https://elsewhere.example.test/v1/models"}), "a redirect is not followed"),
    (httpx.Response(200, text="<html>hello</html>"), "not JSON"),
    (httpx.Response(200, json={"data": "nothing"}), "not a list of models"),
    (httpx.Response(200, content=b"[" + b" " * (model_list.MAX_BYTES + 1) + b"]"), "larger than this harness reads"),
])
def test_an_endpoint_without_a_readable_list_is_an_error_that_names_no_secret(answer, says):
    endpoint = Endpoint(answer)
    with pytest.raises(model_list.ModelListError) as caught:
        fetch("models", "https://api.example.test/v1", endpoint)
    assert says in str(caught.value) and KEY not in str(caught.value)
    assert len(endpoint.requests) == 1  # a redirect is never followed to a second address


def test_an_endpoint_that_cannot_be_reached_or_may_not_be_asked_is_an_error():
    def down(request):
        raise httpx.ConnectError("refused", request=request)

    with pytest.raises(model_list.ModelListError, match="could not be reached"):
        fetch("models", "https://api.example.test/v1", Endpoint(down))
    with pytest.raises(model_list.ModelListError, match="no address"):
        fetch("models", " ", Endpoint())

    # the guard decides before anything is sent: a remote provider on a private address,
    # the metadata address, a URL carrying a login, a scheme that is not http
    for base, address, local in (("https://api.example.test/v1", "10.0.0.5", False),
                                 ("http://169.254.169.254", "169.254.169.254", True),
                                 ("https://user:pw@api.example.test/v1", PUBLIC, False),
                                 ("file:///etc/hosts", PUBLIC, True)):
        endpoint = Endpoint()
        with pytest.raises(model_list.ModelListError, match="refused") as caught:
            fetch("models", base, endpoint, address=address, local=local)
        assert endpoint.requests == [] and "pw" not in str(caught.value).replace("api.example", "")


# -- what a provider offers --------------------------------------------------------------------

def test_the_subscriptions_have_closed_lists_and_ask_nobody(tmp_path):
    endpoint = Endpoint()
    brain = brain_at(tmp_path, endpoint)
    claude = asyncio.run(brain.list_models("anthropic"))
    assert claude["source"] == "curated" and claude["checked_at"] is None and claude["error"] == ""
    ids = [m["id"] for m in claude["models"]]
    assert {"opus", "sonnet", "haiku", "fable", "claude-mythos-5-2", "claude-opus-5-5", "claude-haiku-5-5"} <= set(ids)
    assert "mythos" not in ids  # the CLI refuses it as a name (seen at 2.1.332); the full id is the one it takes
    codex = asyncio.run(brain.list_models("codex"))
    assert codex["source"] == "curated" and [m["id"] for m in codex["models"]] == list(assistant.CODEX_MODELS)
    assert endpoint.requests == []
    with pytest.raises(ModelError):
        asyncio.run(brain.list_models("nope"))


def test_every_provider_says_how_its_models_are_found():
    for name, spec in PROVIDERS.items():
        assert spec.listing in ("none", "curated", "ollama", "v1_models", "models", "anthropic", "agy_cli"), name
        assert bool(spec.curated) == (spec.listing == "curated"), name
        assert bool(spec.no_list) == (spec.listing == "none"), name
        for model in spec.curated + spec.aliases:
            assert model_list.MODEL_ID.match(model), (name, model)


def test_a_provider_that_cannot_be_asked_has_no_list_and_says_why(tmp_path):
    endpoint = Endpoint()
    brain = brain_at(tmp_path, endpoint)
    bedrock = asyncio.run(brain.list_models("bedrock"))
    assert bedrock["source"] == "unknown" and bedrock["models"] == [] and "signed AWS request" in bedrock["error"]
    no_key = asyncio.run(brain.list_models("openai"))            # no key saved: nothing is sent
    assert no_key["source"] == "unknown" and "TH_ASSISTANT_OPENAI_API_KEY" in no_key["error"]
    brain.update_config(provider="openai", token=KEY)
    brain.allow_third_party = False                              # not opted in: nothing is sent
    off = asyncio.run(brain.list_models("openai"))
    assert off["source"] == "unknown" and "third-party" in off["error"]
    assert endpoint.requests == []


def test_a_list_read_from_an_endpoint_is_kept_for_a_while_and_says_when_it_was_read(tmp_path):
    endpoint = Endpoint()
    brain = brain_at(tmp_path, endpoint)
    now = [1000.0]
    brain._models_clock = lambda: now[0]
    brain.update_config(provider="openai", token=KEY)

    first = asyncio.run(brain.list_models("openai"))
    assert first == {"provider": "openai", "models": [{"id": "alpha-1"}, {"id": "beta-2"}], "source": "live",
                     "checked_at": first["checked_at"], "error": ""}
    assert first["checked_at"].endswith("+00:00")
    assert endpoint.requests[0].url.path == "/v1/models" and endpoint.requests[0].headers["host"] == "api.openai.com"
    now[0] += assistant.MODEL_LIST_TTL_S - 1
    assert asyncio.run(brain.list_models("openai")) is first and len(endpoint.requests) == 1
    asyncio.run(brain.list_models("openai", refresh=True))
    assert len(endpoint.requests) == 2
    now[0] += assistant.MODEL_LIST_TTL_S + 1
    asyncio.run(brain.list_models("openai"))
    assert len(endpoint.requests) == 3
    brain.update_config(provider="openai", base_url="https://other.example.test/v1")   # another address: asked again
    asyncio.run(brain.list_models("openai"))
    assert len(endpoint.requests) == 4 and endpoint.requests[-1].headers["host"] == "other.example.test"


def test_a_list_that_could_not_be_read_is_unknown_and_holds_no_secret(tmp_path):
    endpoint = Endpoint(status=401)
    brain = brain_at(tmp_path, endpoint)
    brain.update_config(provider="openai", token=KEY, base_url="https://gateway.example.test/v1?unused=1")
    listed = asyncio.run(brain.list_models("openai"))
    assert listed["source"] == "unknown" and listed["models"] == [] and "HTTP 401" in listed["error"]
    assert KEY not in json.dumps(listed) and "gateway.example.test" not in json.dumps(listed)
    assert set(listed) == {"provider", "models", "source", "checked_at", "error"}


def test_an_augur_provider_is_asked_under_its_own_network_rule_and_a_bridge_may_be_local(tmp_path):
    endpoint = Endpoint()
    brain = brain_at(tmp_path, endpoint, address="10.0.0.5")
    brain.update_config(provider="openai", token=KEY)
    refused = asyncio.run(brain.list_models("openai"))           # a hosted AUGUR provider on a private address
    assert refused["source"] == "unknown" and "refused" in refused["error"] and endpoint.requests == []
    brain.update_config(provider="custom", token=KEY, base_url="http://bridge.example.test:4000")
    assert asyncio.run(brain.list_models("custom"))["source"] == "live"   # the operator's own bridge
    assert endpoint.requests[0].url.path == "/v1/models"


# -- saving a model ----------------------------------------------------------------------------

def test_a_model_the_subscription_does_not_offer_is_refused_for_both_roles(tmp_path, monkeypatch):
    sign_in_codex(tmp_path, monkeypatch)
    brain = brain_at(tmp_path)
    murder = Murder(brain)
    for provider in ("anthropic", "codex"):
        with pytest.raises(ModelError, match="'Astra-123123' is not a model") as caught:
            brain.set_model(provider, "Astra-123123")
        assert PROVIDERS[provider].label in str(caught.value) and not isinstance(caught.value, ModelUnverified)
        with pytest.raises(ModelError, match="'Astra-123123' is not a model"):
            murder.set_role(provider, "Astra-123123")
        with pytest.raises(ModelError):                           # a closed list is not overridden
            brain.set_model(provider, "Astra-123123", override=True)
        with pytest.raises(ModelError):
            murder.set_role(provider, "Astra-123123", override=True)
    assert (brain.provider, brain.model) == ("anthropic", "") and (murder.provider, murder.model) == ("anthropic", "")
    assert not (tmp_path / "state" / "crow.json").exists()

    brain.set_model("anthropic", "opus")
    assert brain.model_verified and json.loads((tmp_path / "state" / "model.json").read_text())["verified"] is True
    assert murder.set_role("codex", assistant.CODEX_MODELS[0])["model_verified"] is True
    assert json.loads((tmp_path / "state" / "crow.json").read_text())["verified"] is True
    brain.set_model("anthropic", "")                              # the provider's default needs no list
    assert brain.available()["model_state"] == "verified"


def test_a_model_is_checked_against_the_list_the_endpoint_gave(tmp_path):
    endpoint = Endpoint()
    brain = brain_at(tmp_path, endpoint)
    murder = Murder(brain)
    brain.update_config(provider="openai", token=KEY)
    asyncio.run(brain.list_models("openai"))

    with pytest.raises(ModelError, match="'gamma-3' is not a model OpenAI API") as caught:
        brain.set_model("openai", "gamma-3", override=True)       # a list that was read is not overridden
    assert not isinstance(caught.value, ModelUnverified)
    with pytest.raises(ModelError, match="'gamma-3' is not a model"):
        murder.set_role("openai", "gamma-3", override=True)
    brain.set_model("openai", "beta-2")
    assert brain.available()["model_verified"] is True and brain.available()["ready"] is True
    role = murder.set_role("openai", "alpha-1")
    assert (role["model_state"], role["model_verified"], role["ready"]) == ("verified", True, True)


def test_without_a_list_a_model_is_saved_only_on_an_explicit_override_and_then_as_unverified(tmp_path):
    endpoint = Endpoint(status=404)
    brain = brain_at(tmp_path, endpoint)
    murder = Murder(brain)
    brain.update_config(provider="bedrock", token=KEY)             # no list exists for it
    brain.update_config(provider="custom", token=KEY, base_url="https://gateway.example.test")   # its list cannot be read
    asyncio.run(brain.list_models("custom"))

    for provider in ("bedrock", "custom"):
        with pytest.raises(ModelUnverified, match="'my-model' cannot be checked"):
            brain.set_model(provider, "my-model")
        with pytest.raises(ModelUnverified, match="Confirm to save it as an unverified model"):
            murder.set_role(provider, "my-model")
    assert brain.provider == "anthropic" and murder.provider == "anthropic"

    brain.set_model("bedrock", "my-model", override=True)
    assert brain.model == "my-model" and brain.model_verified is False
    assert json.loads((tmp_path / "state" / "model.json").read_text())["verified"] is False
    status = brain.available()
    assert (status["model_state"], status["model_verified"], status["ready"]) == ("unverified", False, True)
    assert "signed AWS request" in status["model_reason"]
    role = murder.set_role("custom", "my-model", override=True)
    assert (role["model_state"], role["model_verified"], role["ready"]) == ("unverified", False, True)
    assert "HTTP 404" in role["model_reason"]
    assert json.loads((tmp_path / "state" / "crow.json").read_text())["verified"] is False
    assert Murder(brain).model_verified is False and Brain(brain.workspace, brain.state_dir, allow_third_party=True).model_verified is False


def test_a_provider_with_a_list_that_was_never_read_cannot_be_checked(tmp_path):
    brain = brain_at(tmp_path, Endpoint())
    brain.update_config(provider="openai", token=KEY)
    with pytest.raises(ModelUnverified, match="has not been read yet"):
        brain.set_model("openai", "alpha-1")


def test_ollama_tags_and_claude_aliases_count_as_offered(tmp_path):
    endpoint = Endpoint({"models": [{"name": "qwen3:latest"}, {"name": "llama3.3:70b"}]})
    brain = brain_at(tmp_path, endpoint, address=LOCAL)
    brain.update_config(provider="ollama", base_url="http://localhost:11434")
    asyncio.run(brain.list_models("ollama"))
    for offered in ("qwen3", "qwen3:latest", "llama3.3:70b"):
        assert brain.model_check("ollama", offered)["state"] == "verified", offered
    for missing in ("llama3.3", "qwen3:4b", "other"):
        assert brain.model_check("ollama", missing)["state"] == "not_offered", missing

    endpoint = Endpoint({"data": [{"id": "claude-opus-5-5", "display_name": "Claude Opus 5.5"}], "has_more": False})
    brain = brain_at(tmp_path / "b", endpoint)
    brain.update_config(provider="anthropic_api", token=KEY)
    asyncio.run(brain.list_models("anthropic_api"))
    assert brain.model_check("anthropic_api", "claude-opus-5-5")["state"] == "verified"
    assert brain.model_check("anthropic_api", "opus")["state"] == "verified"        # the CLI's alias
    assert brain.model_check("anthropic_api", "claude-opus-9")["state"] == "not_offered"
    assert brain.model_check("openai", "opus")["state"] == "unverified"             # an alias is the CLI's, not everyone's
    refused = brain.model_check("anthropic_api", "mythos")                          # offered once; the CLI does not take it
    assert refused["state"] == "not_offered" and "use 'claude-mythos-5-2'" in refused["reason"]


def test_a_role_saved_as_mythos_is_not_ready_and_is_told_the_name_the_cli_takes(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    saved = json.dumps({"provider": "anthropic", "model": "mythos", "effort": "high", "verified": True})
    (state / "model.json").write_text(saved)
    (state / "crow.json").write_text(json.dumps({"provider": "anthropic", "model": "mythos", "limits": {"calls": 5}}))

    brain = brain_at(tmp_path)
    murder = Murder(brain)
    status, role = brain.available(), murder.role()
    assert (brain.model, status["model_state"], status["model_verified"], status["ready"]) == ("mythos", "not_offered", False, False)
    assert "'mythos' is not a model Claude (Subscription) offers" in status["reason"]
    assert "use 'claude-mythos-5-2'" in status["reason"]
    assert (role["model_state"], role["ready"]) == ("not_offered", False) and "use 'claude-mythos-5-2'" in role["why"]
    assert (state / "model.json").read_text() == saved  # nothing the operator saved is rewritten for them
    with pytest.raises(ModelError, match="use 'claude-mythos-5-2'"):  # and it cannot be saved anew
        brain_at(tmp_path / "fresh").set_model("anthropic", "mythos")

    brain.set_model("anthropic", "claude-mythos-5-2")
    assert brain.available()["ready"] is True and brain.available()["model_state"] == "verified"
    # a hint is for the Claude runtimes alone: elsewhere the name is just a name
    assert "claude-mythos-5-2" not in brain.model_check("codex", "mythos")["reason"]


def test_changing_the_effort_or_a_limit_does_not_ask_for_the_model_again(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / "model.json").write_text(json.dumps({"provider": "anthropic", "model": "claude-old-1", "effort": ""}))
    (state / "crow.json").write_text(json.dumps({"provider": "codex", "model": "gpt-old"}))
    brain = brain_at(tmp_path)
    murder = Murder(brain)
    assert brain.set_model("anthropic", "claude-old-1", effort="high") == {
        "provider": "anthropic", "model": "claude-old-1", "effort": "high"}
    assert murder.set_role("codex", "gpt-old", effort="low")["effort"] == "low"
    assert brain.model_verified is False and murder.model_verified is False
    with pytest.raises(ModelError):                               # another model is a new choice
        brain.set_model("anthropic", "claude-old-2", effort="high")


# -- what was saved before the check existed -----------------------------------------------------

def test_a_model_saved_before_the_check_loads_and_is_reported_not_ready_until_it_is_corrected(tmp_path, monkeypatch):
    sign_in_codex(tmp_path, monkeypatch)
    state = tmp_path / "state"
    state.mkdir()
    old_model = json.dumps({"provider": "anthropic", "model": "Astra-123123", "effort": "high"})
    old_role = json.dumps({"provider": "codex", "model": "gpt-5.4", "limits": {"calls": 5}, "thinking": False})
    (state / "model.json").write_text(old_model)
    (state / "crow.json").write_text(old_role)

    brain = brain_at(tmp_path)
    murder = Murder(brain)
    assert (brain.provider, brain.model, brain.effort) == ("anthropic", "Astra-123123", "high")
    assert (murder.provider, murder.model, murder.limits.calls, murder.thinking) == ("codex", "gpt-5.4", 5, False)
    status, role = brain.available(), murder.role()
    assert (status["model_state"], status["model_verified"], status["ready"]) == ("not_offered", False, False)
    assert "'Astra-123123' is not a model Claude (Subscription) offers" in status["reason"]
    assert (role["model_state"], role["model_verified"], role["ready"]) == ("not_offered", False, False)
    assert "'gpt-5.4' is not a model OpenAI Codex" in role["why"]
    # loading and reporting changed nothing the operator saved
    assert (state / "model.json").read_text() == old_model and (state / "crow.json").read_text() == old_role

    brain.set_model("anthropic", "sonnet")
    role = murder.set_role("codex", assistant.CODEX_MODELS[1])
    assert brain.available()["ready"] is True and brain.available()["model_state"] == "verified"
    assert role["ready"] is True and role["model_state"] == "verified" and murder.limits.calls == 5


def test_a_saved_model_that_no_list_can_confirm_stays_usable_and_is_shown_unverified(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / "config.json").write_text(json.dumps({"allow_third_party": True}))
    (state / "providers.json").write_text(json.dumps({"bedrock": {"token": KEY}}))
    (state / "model.json").write_text(json.dumps({"provider": "bedrock", "model": "us.anthropic.some-profile-v1:0"}))
    (state / "crow.json").write_text(json.dumps({"provider": "bedrock", "model": "us.anthropic.some-profile-v1:0"}))
    brain = brain_at(tmp_path)
    status, role = brain.available(), Murder(brain).role()
    assert (status["model_state"], status["model_verified"], status["ready"]) == ("unverified", False, True)
    assert (role["model_state"], role["model_verified"], role["ready"]) == ("unverified", False, True)


def test_the_crows_default_to_the_brains_model_under_the_same_rule(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / "model.json").write_text(json.dumps({"provider": "anthropic", "model": "Astra-123123"}))
    brain = brain_at(tmp_path)
    role = Murder(brain).role()                                   # no crow.json: the brain's choice
    assert (role["provider"], role["model"], role["model_state"], role["ready"]) == (
        "anthropic", "Astra-123123", "not_offered", False)


# -- the service and the core ------------------------------------------------------------------

def service(tmp_path, endpoint: Endpoint, **kw):
    brain = brain_at(tmp_path, endpoint, **kw)
    return brain, assistant.create_assistant_app(brain=brain, core="")


def test_the_service_lists_models_and_refuses_or_asks_on_save(tmp_path):
    endpoint = Endpoint()
    brain, app = service(tmp_path, endpoint)
    brain.update_config(provider="openai", token=KEY)
    brain.update_config(provider="bedrock", token=KEY)
    with TestClient(app) as c:
        listed = c.get("/models", params={"provider": "openai"}).json()
        assert listed["source"] == "live" and [m["id"] for m in listed["models"]] == ["alpha-1", "beta-2"]
        assert c.get("/models", params={"provider": "anthropic"}).json()["source"] == "curated"
        assert c.get("/models", params={"provider": "bedrock"}).json()["source"] == "unknown"
        assert c.get("/models", params={"provider": "nope"}).status_code == 404
        before = len(endpoint.requests)
        c.get("/models", params={"provider": "openai", "refresh": "true"})
        assert len(endpoint.requests) == before + 1

        for path, refused in (("/model", 400), ("/murder/role", 422)):
            bad = c.post(path, json={"provider": "openai", "model": "gamma-3"})
            assert bad.status_code == refused and "'gamma-3' is not a model OpenAI API" in bad.json()["detail"]
            bad = c.post(path, json={"provider": "anthropic", "model": "Astra-123123", "override": True})
            assert bad.status_code == refused and "Astra-123123" in bad.json()["detail"]
            ask = c.post(path, json={"provider": "bedrock", "model": "my-profile"})
            assert ask.status_code == 409 and "unverified" in ask.json()["detail"]
            assert c.post(path, json={"provider": "openai", "model": "beta-2"}).status_code == 200
            saved = c.post(path, json={"provider": "bedrock", "model": "my-profile", "override": True})
            assert saved.status_code == 200
            assert (saved.json()["model_state"], saved.json()["model_verified"]) == ("unverified", False)


def test_the_service_reads_the_list_before_a_save_and_once_more_for_a_model_added_since(tmp_path):
    installed = [{"name": "qwen3:4b"}]
    endpoint = Endpoint(lambda request: {"models": list(installed)})
    brain, app = service(tmp_path, endpoint, address=LOCAL)
    now = [50.0]
    brain._models_clock = lambda: now[0]
    with TestClient(app) as c:
        # the settings and the model arrive together: the list is read from the address just saved
        saved = c.post("/config", json={"provider": "ollama", "base_url": "http://localhost:11434",
                                        "activate": True, "model": "qwen3:4b"})
        assert saved.status_code == 200 and saved.json()["model_state"] == "verified"
        assert endpoint.requests[-1].url.path == "/api/tags"
        asked = len(endpoint.requests)

        installed.append({"name": "llama3.3:70b"})                # pulled since the list was read
        now[0] += assistant.MODEL_LIST_RETRY_S + 1
        assert c.post("/murder/role", json={"provider": "ollama", "model": "llama3.3:70b"}).status_code == 200
        assert len(endpoint.requests) == asked + 1
        refused = c.post("/config", json={"provider": "ollama", "activate": True, "model": "never-pulled"})
        assert refused.status_code == 400 and "never-pulled" in refused.json()["detail"]
        assert brain.model == "qwen3:4b"


def test_every_save_route_reads_the_list_itself_when_nobody_has_yet(tmp_path):
    for path, body in (("/model", {}), ("/murder/role", {}), ("/config", {"activate": True})):
        endpoint = Endpoint()
        brain, app = service(tmp_path / path.strip("/").replace("/", "-"), endpoint)
        brain.update_config(provider="openai", token=KEY)
        with TestClient(app) as c:
            assert endpoint.requests == []                         # nobody opened the list first
            saved = c.post(path, json={"provider": "openai", "model": "beta-2", **body})
            assert saved.status_code == 200, (path, saved.text)
            assert saved.json()["model_state"] == "verified" and len(endpoint.requests) == 1
            assert c.post(path, json={"provider": "openai", "model": "gamma-3", **body}).status_code in (400, 422)


def test_what_the_service_answers_is_the_shape_the_tab_is_typed_with(tmp_path):
    endpoint = Endpoint({"data": [{"id": "claude-opus-5-5", "display_name": "Claude Opus 5.5"}]})
    brain = brain_at(tmp_path, endpoint)
    brain.update_config(provider="anthropic_api", token=KEY)
    brain.update_config(provider="bedrock", token=KEY)
    for provider in ("anthropic", "anthropic_api", "bedrock"):
        listed = asyncio.run(brain.list_models(provider))
        typed = model_list.ModelList.model_validate(listed)
        assert typed.provider == provider and typed.model_dump(exclude_none=True).keys() <= listed.keys() | {"checked_at"}
    assert asyncio.run(brain.list_models("anthropic_api"))["models"] == [
        {"id": "claude-opus-5-5", "label": "Claude Opus 5.5"}]


def test_the_core_passes_the_list_and_the_override_through_and_records_what_was_verified(settings, runner, tmp_path, monkeypatch):
    endpoint = Endpoint()
    brain, assistant_app = service(tmp_path, endpoint)
    brain.update_config(provider="openai", token=KEY)
    brain.update_config(provider="bedrock", token=KEY)

    from turboharness.api import app as core_app
    real = httpx.AsyncClient

    def routed(*args, **kwargs):                                  # the core's road to the assistant service
        if kwargs.get("base_url") == "http://assistant.invalid":
            kwargs["transport"] = httpx.ASGITransport(app=assistant_app)
        return real(*args, **kwargs)

    monkeypatch.setattr(core_app.httpx, "AsyncClient", routed)
    c = core_client(settings.model_copy(update={"assistant_url": "http://assistant.invalid"}), runner)
    sign_in(c)
    headers = {"X-Operator-Token": c.token}

    assert c.get("/api/assistant/models", params={"provider": "openai"}, headers={"X-Operator-Token": ""}).status_code == 401
    listed = c.get("/api/assistant/models", params={"provider": "openai"}, headers=headers).json()
    assert listed["source"] == "live" and KEY not in json.dumps(listed)

    refused = c.post("/api/murder/role", json={"provider": "openai", "model": "gamma-3"}, headers=headers)
    assert refused.status_code == 422 and "gamma-3" in refused.json()["detail"]
    ask = c.post("/api/murder/role", json={"provider": "bedrock", "model": "my-profile"}, headers=headers)
    assert ask.status_code == 409
    assert c.post("/api/murder/role", json={"provider": "openai", "model": "beta-2"}, headers=headers).status_code == 200
    assert c.post("/api/murder/role", json={"provider": "bedrock", "model": "my-profile", "override": True},
                  headers=headers).status_code == 200
    assert c.post("/api/assistant/model", json={"provider": "anthropic", "model": "Astra-123123"},
                  headers=headers).status_code == 400
    assert c.post("/api/assistant/model", json={"provider": "bedrock", "model": "my-profile", "override": True},
                  headers=headers).status_code == 200

    records = [(e["kind"], e["payload"]) for e in c.harness.evidence.read(limit=200)
               if e["kind"] in ("crow_role_changed", "assistant_model_changed")]
    assert [(kind, data["model"], data["model_verified"]) for kind, data in records] == [
        ("crow_role_changed", "beta-2", True), ("crow_role_changed", "my-profile", False),
        ("assistant_model_changed", "my-profile", False)]
    assert KEY not in json.dumps(records)


# -- DeepSeek's own API and Deploy.com ---------------------------------------------------------


def test_deepseek_and_deploy_are_third_party_apis_asked_where_they_answer(tmp_path):
    """Both speak the OpenAI-compatible API, on bases that differ by one path element: DeepSeek's
    has no version and gets /v1 added by this harness, Deploy.com's already ends in /api/v1. The
    list is read where each answers it and a run's own requests go beside it."""
    from urllib.parse import urlsplit

    from turboharness.augur.wire_openai import _completions_url

    endpoint = Endpoint({"data": [{"id": "deepseek-flash"}, {"id": "deepseek-ai/deepseek-v4.1-flash-1017"}]})
    brain = brain_at(tmp_path, endpoint)
    for name, base, listed, chat in (
        ("deepseek", "https://api.deepseek.com", "/v1/models", "/v1/chat/completions"),
        ("deploy", "https://api.deploy.com/api/v1", "/api/v1/models", "/chat/completions"),
    ):
        spec = PROVIDERS[name]
        assert spec.third_party and not spec.local and spec.category == "api", name
        assert spec.runtime == "augur_openai" and spec.default_base_url == base, name
        brain.update_config(provider=name, token=KEY)
        assert asyncio.run(brain.list_models(name))["source"] == "live", name

        host = urlsplit(base).hostname
        # asked at the pinned address, for the provider's own name
        (request,) = [r for r in endpoint.requests if r.headers["host"] == host]
        assert request.method == "GET" and request.url.host == PUBLIC, name
        assert request.url.path == listed and request.extensions.get("sni_hostname") == host, name
        assert request.headers["authorization"] == f"Bearer {KEY}", name

        built = brain.augur_spec_for(name, "deepseek-flash")
        assert built.base_url == base and built.local is False and built.api_key == KEY, name
        assert _completions_url(built.base_url) == base + chat, name

        # a model the endpoint does not offer is refused, for the brain and for the crows
        assert brain.model_check(name, "deepseek-flash")["state"] == "verified", name
        assert brain.model_check(name, "astra-123123")["state"] == "not_offered", name
        with pytest.raises(ModelError):
            brain.set_model(name, "astra-123123")
        murder = Murder(brain)
        with pytest.raises(ModelError):
            murder.set_role(name, "astra-123123")
        assert murder.set_role(name, "deepseek-flash")["provider"] == name
