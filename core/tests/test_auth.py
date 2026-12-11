import pytest

from turboharness.auth import AuthError, OperatorAuth


def test_setup_once_then_login(tmp_path):
    path = tmp_path / "operator.auth"
    auth = OperatorAuth(path)
    assert auth.setup_required and auth.setup_token

    with pytest.raises(AuthError):
        auth.login("anything at all")  # nothing set yet
    with pytest.raises(AuthError):
        auth.setup("wrong-token", "correct horse battery")
    with pytest.raises(AuthError) as short:
        auth.setup(auth.setup_token, "short")
    assert short.value.status == 422

    token = auth.setup_token
    auth.setup(token, "correct horse battery")
    assert not auth.setup_required and auth.setup_token is None
    with pytest.raises(AuthError) as again:
        auth.setup(token, "another passphrase!")  # the setup token is dead
    assert again.value.status == 409

    # nothing usable is stored: no passphrase, no session
    stored = path.read_text()
    assert "correct horse" not in stored

    with pytest.raises(AuthError):
        auth.login("wrong passphrase!!")
    session = auth.login("correct horse battery")
    assert auth.check(session) and not auth.check("") and not auth.check("guess")
    assert session not in stored
    auth.logout(session)
    assert not auth.check(session)

    # a restart keeps the passphrase and drops sessions; no new setup token
    restarted = OperatorAuth(path)
    assert not restarted.setup_required and restarted.setup_token is None
    assert not restarted.check(session)
    assert restarted.check(restarted.login("correct horse battery"))


def test_sessions_expire_and_attempts_are_throttled(tmp_path):
    now = [0.0]
    auth = OperatorAuth(tmp_path / "operator.auth", clock=lambda: now[0])
    auth.setup(auth.setup_token, "correct horse battery")
    session = auth.login("correct horse battery")
    now[0] += 13 * 3600
    assert not auth.check(session)

    for _ in range(10):
        with pytest.raises(AuthError) as wrong:
            auth.login("nope nope nope")
        assert wrong.value.status == 401
    with pytest.raises(AuthError) as limited:
        auth.login("correct horse battery")  # even the right one is refused while throttled
    assert limited.value.status == 429
    now[0] += 61
    assert auth.check(auth.login("correct horse battery"))
