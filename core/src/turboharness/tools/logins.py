"""How a login is written for a tool."""

from __future__ import annotations


def sam(name: str) -> str:
    """The sAMAccountName of a login however it was written -- `user`, `DOMAIN\\user` or
    `user@domain` -- for the tools that take the domain separately: nxc's `-u` with `-d` or
    `--local-auth`, and impacket's examples, which take `domain/user` as one positional.

    nxc passes username and domain to the bind as they are and splits nothing (its
    protocols/smb.py plaintext_login calls conn.login(username, password, domain); no protocol
    handles a `@` in the user name), so a UPN given next to `-d` is a login as the user
    "user@domain" -- refused. certipy is the other way round: it takes a UPN (`-u user@domain`),
    and certipy.py builds it one."""
    return name.rsplit("\\", 1)[-1].split("@", 1)[0].strip()
