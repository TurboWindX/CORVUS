"""Environment shared by assistant CLI processes before provider-specific authentication."""

import os


_RUNTIME = frozenset({
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE",
    "TZ", "TMP", "TMPDIR", "TEMP", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME",
    "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
    "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
    "HOMEDRIVE", "HOMEPATH", "USERNAME", "PROGRAMFILES", "PROGRAMDATA",
})


def cli_env(*, login: bool = False) -> dict[str, str]:
    """Do not inherit credentials, backend URLs, or arbitrary harness configuration."""
    env = {key: value for key, value in os.environ.items() if key in _RUNTIME}
    env.update(NO_COLOR="1", TERM="dumb")
    if login:
        env["BROWSER"] = "false"
    return env


def inherit(env: dict[str, str], *names: str) -> None:
    """Opt in to named settings only at the matching provider boundary."""
    for name in names:
        if value := os.environ.get(name):
            env[name] = value
