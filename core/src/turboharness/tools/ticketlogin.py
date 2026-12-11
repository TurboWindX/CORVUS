"""A request that can log in with a Kerberos ticket the depot holds (pass-the-ticket).

The engine reveals a ticket item as one keyword, `ccache_b64`, and the runner puts the cache where
the tool reads it (KRB5CCNAME) from that field alone. A request that has `use_ccache` and no field
for the ticket says it takes a ticket and cannot: eleven tools were like that until 2026-12-10.
They inherit this now: the field, its check, and the pairing -- a ticket given means use_ccache,
and use_ccache without a ticket is refused (nothing could log in)."""

from __future__ import annotations

import base64

from pydantic import BaseModel, field_validator, model_validator


def check_ccache(value: str | None) -> str | None:
    """A credential cache as the engine reveals it: base64, and a Kerberos cache begins with 05 04."""
    if value is None:
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        raise ValueError("ccache_b64: a Kerberos credential cache, base64")
    if not raw.startswith(b"\x05\x04"):
        raise ValueError("ccache_b64: not a Kerberos credential cache (it does not begin with 05 04)")
    return value


class TicketLogin(BaseModel):
    """Mixed into a request by inheritance: the request gains `ccache_b64` and the rule that pairs
    it with its own `use_ccache`."""

    ccache_b64: str | None = None   # the ticket the engine revealed

    @field_validator("ccache_b64")
    @classmethod
    def _ccache(cls, value: str | None) -> str | None:
        return check_ccache(value)

    @model_validator(mode="after")
    def _ticket_login(self):
        if self.ccache_b64 is not None:
            # a ticket given is the login, whatever the caller left use_ccache at
            self.use_ccache = True
        elif getattr(self, "use_ccache", False):
            raise ValueError("use_ccache without a ticket: a ticket login needs the ticket (ccache_b64)")
        return self
