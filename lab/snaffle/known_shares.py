"""pysnaffler over shares named on the command line, inside the runner image (its own venv's python).

    /opt/pysnaffler/bin/python /repo/lab/snaffle/known_shares.py TARGET USER PASSWORD OUT.tsv SHARE...

Since 2026-12-12 no plan runs pysnaffler: it stays in the image for one commit, and this is the
old half of lab/snaffle/side_by_side.sh, which compares it with CORVUS's own share classifier.
It goes when that does.

The one thing a lab server may not give is the enumeration of a host's shares (NetShareEnum over
the srvsvc pipe: impacket's smbserver.py has no such pipe, and a bare smbd from the distribution
does not start the service either). Everything past that point -- the rule set, the downloads,
the reading of a file's content, the triage, and the line the tool writes -- is the tool's own, and
this runs exactly that: the tool's scanner over shares named here instead of enumerated, with its
result lines written as its scanner writes them.
"""

import asyncio
import sys
from urllib.parse import quote

from aiosmb.commons.connection.factory import SMBConnectionFactory
from aiosmb.commons.interfaces.machine import SMBMachine
from aiosmb.commons.interfaces.share import SMBShare
from asysocks.unicomm.common.scanner.common import ScannerData

from pysnaffler.ruleset import SnafflerRuleSet
from pysnaffler.scanner import SMBProtocolClient, SnafflerScanner
from pysnaffler.snaffler import pySnaffler


def main() -> int:
    target, user, password, out, *shares = sys.argv[1:]
    asyncio.run(run(target, user, password, out, shares))
    return 0


async def run(target: str, user: str, password: str, out: str, shares: list[str]) -> None:
    async def named_shares(self, fetch_share_sd: bool = False):
        # standing in for SMBMachine.list_shares: the shares this lab has, instead of NetShareEnum
        for name in shares:
            yield SMBShare(name=name, fullpath=f"\\\\{target}\\{name}"), None

    SMBMachine.list_shares = named_shares
    url = f"smb2+ntlm-password://{user}:{quote(password, safe='')}@{target}"
    factory = SMBConnectionFactory.from_url(url)
    # the settings tools/snaffle.py passes on the command line, in the constructor's own order
    snaffler = pySnaffler(
        SnafflerRuleSet.load_default_ruleset(), 10 * 1024 * 1024, 16, 2, 4,
        False, "/ws/dl", False, False, 160, 160, False,
    )
    scanner = SnafflerScanner(factory, snaffler)
    queue: asyncio.Queue = asyncio.Queue()
    client = SMBProtocolClient(factory, target)
    await client.connect_to_target(target)
    task = asyncio.create_task(scanner.snaffle_machine(client, "lab", target, queue))
    written = 0
    with open(out, "w", newline="") as handle:
        while not (task.done() and queue.empty()):
            try:
                result = await asyncio.wait_for(queue.get(), 30)
            except asyncio.TimeoutError:
                break
            if not isinstance(result, ScannerData):
                continue
            line = result.data.to_line()
            if line:
                handle.write(line + "\r\n")
                written += 1
    print(f"lines written: {written}; scanner ended: {task.done()}")
    if task.done() and task.exception() is not None:
        print(f"scanner error: {task.exception()!r}"[:300])
    snaffler.print_stats()


if __name__ == "__main__":
    sys.exit(main())
