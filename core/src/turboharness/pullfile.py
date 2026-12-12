"""Pull files off a share, one at a time, streamed to a job's hold directory.

WHY IT EXISTS. A plan can keep a file a rule hit, or name files to take off a share (a database
backup, a dump, a configuration tree). Those are gigabytes, and no job result can carry them: a
result is polled whole. So the tool writes each file to the disk of a directory the job was given
(the hold), says in a manifest what it wrote -- name, path, size, digest -- and the runner serves
each file from the hold to the core, which seals it into the depot. This script streams each file
to disk a chunk at a time (measured peak RSS on a 3 GiB pull: ~100 MiB over SMB with cyclic GC
every 16 chunks, ~29 MiB over NFS; bounded and independent of file size), and it states a file's
size before it takes a byte of it.

WHERE A PULLED FILE IS. On the runner's disk, in the clear, from the moment it is written until
the core says it has it (the runner's release call). It is not a store: it is a job's holding
place, with the life of a job's workspace and no longer -- release, expiry, or the runner's start
ends it (runner.py says the times).

THE COMMAND LINE, as tools/pullfile.py passes it:
  pullfile --out DIR --hold DIR [--reserve BYTES] [--timeout N] <url> -- <share\\path>...
  --out DIR         where the manifest is written (the job's workspace)
  --hold DIR        where each file is written, by its id
  --reserve BYTES   what the disk must have free after a file is written (2 GiB)
  --budget BYTES   what the engagement's file quota leaves for this run: a file that would take
                   the run past it, counting the files before it, is a NO ROOM row and is never read
  --timeout N       seconds a wait on one connection may last (30)
  <url>             the login, as the share classifier takes it: smb2+ntlm-password://,
                    smb2+ntlm-nt://, smb2+kerberos+..., or nfs://host/?privport=1&uid=0&gid=0
  <share\\path>     a file by its path under a share (SMB: share\\dir\\file) or under an export
                    (NFS: /export\\dir\\file)

WHAT IS WRITTEN. <out>/pull_<time>.json:
  {"files": [{id, status, host, share, path, name, unc, listed, size, sha256, mime, file, why}],
   "pulled": n, "bytes": b, "refused": m, "error": ""}
One row a file, in the order asked for, ids f1, f2... over every host. `listed` is the size the
host gave before a byte was taken and `size` what was written (a file that grew in between says
both). A row's status:
  pulled     written whole to the hold as <hold>/<id>, with its SHA-256
  missing    the host has no such file
  folder     it is a folder, not a file
  unreadable the host would not say what it is
  no_room    the disk cannot take it, or the engagement's file quota has no room for it in this
             run: `why` says the numbers (what is free, what is kept in reserve, what the quota
             leaves, what the files before it took, its size) -- and not a byte was read
  failed     the read broke or the disk filled after some bytes: the partial file is removed and
             `why` says what happened and after how many bytes
The last line on standard output is "Pulled <n> files Totaling <size> Refused <m>". The exit
status is 0 whenever the tool ran, as the share classifier's is: what went wrong is in the
manifest, where the job looks for it. A login that fails is `error`, in plain words, with no file.
Nothing on standard output or in the manifest carries the login.

HOW IT READS. Over SMB impacket's getFile hands a callback chunk after chunk (with cyclic
gc.collect() every 16 chunks in ImpacketHost.stream to reclaim impacket's cyclic SMB3 packet
garbage, keeping 3 GiB peak RSS around ~100 MiB instead of ~330 MiB), and over NFS the CORVUS
client's read (nfsv3.py) is asked for a 1 MiB chunk at a time (~29 MiB peak RSS); each chunk is
written, hashed and dropped. A file is written under <id>.part and renamed to <id> only when it is
whole, so a file under its id in the hold is always a whole one.

WHERE IT HAS RUN. On the lab's Samba and nfs-ganesha servers only (lab/snaffle): see the tests in
core/tests/test_pullfile.py, which run it on stand-ins.
"""

from __future__ import annotations

import argparse
import datetime
import errno
import hashlib
import json
import mimetypes
import os
import pathlib
import re
import shutil
import sys

try:                                     # imported as a module of the package (the tests)
    from turboharness import nfsv3
    from turboharness import shareclass as sc
except ImportError:                      # run as a script, as the image's job runs it
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
    import nfsv3
    import shareclass as sc

RESERVE = 2 * 1024 ** 3                 # what the disk keeps free after a file is written
CHUNK = 1 << 20                       # a file is read a mebibyte at a time over NFS
STATUSES = ("pulled", "missing", "folder", "unreadable", "no_room", "failed")
SAFE = re.compile(r"[\x00-\x1f\x7f]")


def free_bytes(folder: pathlib.Path) -> int:
    """What the disk that holds `folder` has free."""
    return shutil.disk_usage(str(folder)).free


def plain(text: str, limit: int = 300) -> str:
    """Text as a line of the manifest can carry it: no control character, cut at `limit`."""
    return SAFE.sub(" ", str(text))[:limit].strip()


def _stream(session, share: str, path: str, sink) -> None:
    """Hand the file to `sink`, a chunk at a time: the host session's own stream, as a session
    made by the classifier has it over NFS (nfsv3.Host.stream) and over SMB (ImpacketHost.stream).
    A session of an older kind is read as this script read at first: impacket's getFile callback
    over SMB, and the NFS client's read a chunk at a time."""
    stream = getattr(session, "stream", None)
    if stream is not None:
        stream(share, path, sink)
        return
    if getattr(session, "protocol", "smb") == "nfs":
        handle, _ = session._file(share, path)
        offset = 0
        while True:
            data, at_end = nfsv3.read(session.nfsd, handle, offset, CHUNK)
            if data:
                sink(data)
            if at_end or not data:
                return
            offset += len(data)
        return
    session.conn.getFile(share, path, sink, shareAccessMode=7)   # read, write and delete shared


def pull(session, host: str, target: str, hold: pathlib.Path, file_id: str,
         reserve: int = RESERVE, budget: int | None = None, spent: int = 0) -> dict:
    """One file off a host into the hold: its row. The size is stated first, and before a byte is
    read the disk is asked whether it can take the file, and, when `budget` is given (what the
    engagement's file quota leaves for this run), whether the quota can: a file that would take
    the run past it, counting the `spent` bytes of the files before it, is never read. The
    quota's answer saves work and says why sooner; the depot checks it again when the file
    arrives, since the quota's use can change while the job runs. A file that breaks off mid-read
    leaves nothing behind: a partial file is never loot."""
    share, _, path = target.partition("\\")
    row = {"id": file_id, "status": "unreadable", "host": host, "share": share, "path": path,
           "name": path.rsplit("\\", 1)[-1], "unc": "", "listed": None, "size": None, "sha256": "",
           "mime": mimetypes.guess_type(path.rsplit("\\", 1)[-1])[0] or "", "file": "", "why": ""}

    def refused(status: str, why: str) -> dict:
        row.update(status=status, why=plain(why))
        return row

    row["unc"] = sc.root_of(session, host, share) + "\\" + path
    try:
        entry = session.entry(share, path)
    except Exception as exc:  # noqa: BLE001 -- a host that will not say is said of, and the rest go on
        if sc.not_there(exc) or sc.status_of(exc) in {0xC000000F, 0xC0000034, 0xC00000CC}:
            return refused("missing", "the host has no file at that path")
        return refused("unreadable", sc.reason(exc))
    if entry is None:
        return refused("missing", "the host has no file at that path")
    if entry.is_dir:
        return refused("folder", "it is a folder: name a file")
    row["listed"] = entry.size
    if budget is not None and spent + entry.size > budget:
        return refused("no_room", "the engagement's file quota leaves %s for this run, the files before it took %s, "
                                "and the file is %s" % (sc.human(budget), sc.human(spent), sc.human(entry.size)))
    free = free_bytes(hold)
    if free - reserve < entry.size:
        return refused("no_room", "the disk has %s free and keeps %s in reserve, and the file is %s" % (
            sc.human(free), sc.human(reserve), sc.human(entry.size)))
    whole, part = hold / file_id, hold / (file_id + ".part")
    digest, written = hashlib.sha256(), 0
    try:
        with open(part, "xb", buffering=0) as handle:
            def sink(data: bytes) -> None:
                nonlocal written
                handle.write(data)
                digest.update(data)
                written += len(data)

            _stream(session, share, path, sink)
            handle.flush()
            os.fsync(handle.fileno())
        # (a file that grew or shrank between the listing and the read: what was read is what is
        # kept, under its id, and the row says both sizes)
        os.replace(part, whole)
    except Exception as exc:  # noqa: BLE001 -- a broken read or a full disk: said, and nothing kept
        _remove(part)
        if isinstance(exc, OSError) and exc.errno == errno.ENOSPC:
            return refused("failed", "the disk filled after %s" % sc.human(written))
        said = sc.reason(exc)
        return refused("failed", "%s after %s" % (said, sc.human(written)) if written else said)
    row.update(status="pulled", size=written, sha256=digest.hexdigest(), file=file_id)
    return row


def _remove(path: pathlib.Path) -> None:
    """Remove a file if it is there, whatever else is going on."""
    try:
        path.unlink()
    except OSError:
        pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pullfile", description="Pull files off a share into a job's hold directory.")
    parser.add_argument("--out", required=True, help="where the manifest is written")
    parser.add_argument("--hold", required=True, help="where each file is written, by its id")
    parser.add_argument("--reserve", type=int, default=RESERVE, help="bytes the disk keeps free after a file (default 2 GiB)")
    parser.add_argument("--budget", type=int, default=None,
                        help="bytes the engagement's file quota leaves for this run: a file past it is never read")
    parser.add_argument("--timeout", type=int, default=sc.TIMEOUT, help="seconds a wait on one connection may last")
    parser.add_argument("--dc", default="", help="the domain controller's address, for a Kerberos login")
    parser.add_argument("--hostnames", default="",
                        help="address=DNS name for each host a Kerberos login names: the name its service ticket is for")
    parser.add_argument("url", help="the login, as the share classifier takes it")
    parser.add_argument("targets", nargs="*", help="share\\path of each file")
    return parser


def login_of(url: str) -> dict:
    """The URL as the share classifier reads it: an NFS URL by its own reader, the rest by the
    SMB one. Raises ValueError, in the classifier's words."""
    if url.lower().startswith("nfs://"):
        return sc.parse_nfs_url(url)
    return sc.parse_url(url)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        login = login_of(args.url)
    except ValueError as exc:
        print("pullfile: %s" % exc, file=sys.stderr)
        return 2
    hosts = [login["host"]]
    login["dc"] = args.dc.strip() or None
    try:
        names = sc.host_names(args.hostnames)
        need = sc.kerberos_needs(login, hosts, login["dc"], names)
    except ValueError as exc:
        need = str(exc)
    if need:
        print("pullfile: %s" % need, file=sys.stderr)
        return 2
    targets = [t for t in args.targets if t]
    bad = [t for t in targets if "\\" not in t or t.startswith("\\") or SAFE.search(t) or len(t) > 1000]
    if bad or not targets:
        print("pullfile: each file is share\\path (a share's name or an export's path, a backslash, the file's path under it); "
              "not: %s" % plain(bad[0] if bad else "none given", 120), file=sys.stderr)
        return 2
    hold, out = pathlib.Path(args.hold), pathlib.Path(args.out)
    hold.mkdir(parents=True, exist_ok=True)
    out.mkdir(parents=True, exist_ok=True)
    started = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    files: list[dict] = []
    error = ""
    session = None
    try:
        session = sc.make_host(login["host"], login, names.get(login["host"], ""), args.timeout)
        try:
            session.connect()
        except Exception as exc:  # noqa: BLE001 -- a refused login is said, and nothing is asked of the share
            said = str(exc) if login.get("nfs") else sc.explain(exc, login, session.name)
            error = plain(("could not reach the NFS server: " if login.get("nfs") else "could not log in: ") + said)
    except Exception as exc:  # noqa: BLE001 -- the session itself could not be made
        error = plain("could not start the session: " + sc.reason(exc))
    if not error:
        budget = max(args.budget, 0) if args.budget is not None else None
        spent = 0
        for number, target in enumerate(targets, 1):
            row = pull(session, login["host"], target, hold, "f%d" % number, max(args.reserve, 0), budget, spent)
            files.append(row)
            if row["status"] == "pulled":
                spent += row["listed"] or 0      # as the host listed it: what the quota will be asked for
    if session is not None:
        try:
            session.close()
        except Exception:  # noqa: BLE001 -- closing a broken session is best effort
            pass
    pulled = [row for row in files if row["status"] == "pulled"]
    written = {"files": files, "pulled": len(pulled), "bytes": sum(row["size"] for row in pulled),
               "refused": len(files) - len(pulled), "error": error}
    with open(out / f"pull_{started}.json", "w", encoding="utf-8", newline="\n") as handle:
        json.dump(written, handle, indent=1, ensure_ascii=False)
    print("Pulled %d files Totaling %s Refused %d" % (len(pulled), sc.human(written["bytes"]), written["refused"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
