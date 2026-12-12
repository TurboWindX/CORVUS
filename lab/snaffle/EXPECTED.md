# What the lab's share server gives

Every file `samba.sh` serves, and what CORVUS's share classifier writes about it. The rule set is
Snaffler's at commit `50ed783`, all 88 rules, so this table is derived from those rule files and
from what Snaffler does over them, checked by `tests/test_shareclass.py` on the same files held in
memory, and seen on the real server by `check.sh`, against `golden.tsv` (31 lines).

Every share the login can list gives a Green line first, rule `ReadableShare`, the share's comment
as its text (empty on this server): `scripts`, `Users`, `SYSVOL`, `public`, `ADMIN$` and
`SCCMContentLib$`. `ADMIN$` also gives Black `KeepDollarShares` and `SCCMContentLib$` Yellow
`KeepSCCMShares`. `print$` is discarded by a share rule: nothing.

The six files `samba.sh` served first:

| File | Rules that match it | Lines |
|---|---|---|
| `scripts\web.config` | relayed by its extension | Yellow `KeepDbConnStringPw`, the connection string as the text |
| `SYSVOL\unattend.xml` | relayed by its name and extension | Red `KeepPassOrKeyInCode` (the password inside an XML element) |
| `Users\admin\vault.kdbx` | `KeepPassMgrsByExtension` | Black, no text; opened and not read |
| `scripts\reset.ps1` | `RelayPsByExtension` | nothing: the rule wants "password", and the script says `$pass` |
| `Users\admin\vnc.ini` | relayed by its extension | nothing: no rule has `password = ` in an ini |
| `public\readme.txt` | relayed by its extension | nothing |

The edge files added with the classifier:

| File | What it shows | Lines |
|---|---|---|
| `scripts\crlf.ps1` | CRLF line ends and a backslash in the text, written out on one line | Red `KeepCmdCredentials`, Red `KeepPassOrKeyInCode`; the text ends `\r\n` and holds `C:\\temp` |
| `public\empty.kdbx` | 0 bytes | Black `KeepPassMgrsByExtension`, no text: its name is a hit, whatever its size |
| `public\big.vmdk` | one byte over 10 MB | Red `KeepVMDisksByExtension`, no text: reported without being read, and no content rule names it |
| `public\Windows\System32\x.kdbx` | under a discarded path | nothing: the directory is not entered |
| `public\locked\locked.kdbx` | a directory the login cannot list | one error line with `-e`; the walk goes on |
| share `ADMIN$` with `admin.kdbx` | a dollar share | Black `KeepDollarShares` for the share, Black `KeepPassMgrsByExtension` for the file |
| share `print$` with `driver.kdbx` | a share the rules discard | nothing |

The files of what Snaffler.exe does, added on 2026-12-12:

| File | What it shows | Lines |
|---|---|---|
| `Users\admin\utf16.ps1` | UTF-16, with its mark (`FF FE`) | Red `KeepCmdCredentials`, Red `KeepPassOrKeyInCode`, the `$password = ` line as the text |
| `public\utf8bom.ps1` | UTF-8 with its mark (`EF BB BF`) | the same two, Red |
| `public\utf16be.ps1` | UTF-16 the other way round (`FE FF`) | the same two, Red |
| `public\utf32.ps1` | UTF-32, with its mark (`FF FE 00 00`) | the same two, Red |
| `public\utf16nobom.ps1` | UTF-16 with no mark | nothing: Snaffler reads a file by the mark at its front, and without one this is not text |
| `public\sdk\credentialprovider.idl` | a name a rule wants and a PostMatch rule drops | nothing |
| `public\big.ps1` | too large, and only a relay names it | nothing: a relay rule is never a line, and its content rules did not run |
| `public\certs\lab-open.pem` | a certificate with its key, no password | Red `RelayCertByExtension`: `HasPrivateKey,NoPasswordRequired,Subject:CN=lab-open,KeyEncipherment, DigitalSignature,Server Authentication\|Client Authentication,DNS Name=lab-open.lab,Expiry:2040-01-01 00:00:00,Issuer:CN=lab-open` |
| `public\certs\lab-ca.p12` | a CA's, with a password that is one of Snaffler's guesses | Red: `PasswordCracked: mimikatz,HasPrivateKey,Subject:CN=lab-ca,IsCACert,CrlSign, KeyCertSign, DigitalSignature,Expiry:2040-01-01 00:00:00,Issuer:CN=lab-ca` |
| `public\certs\lab-locked.pfx` | with a password that is none of the guesses | Red: `HasPassword,LookNearbyFor.txtFiles` |
| `public\certs\lab-nocert.der` | a certificate, and no key | Red, no text (as in Snaffler: reported, and nothing to say) |
| `public\certs\lab-onlykey.pem` | a key and no certificate | Red: `HasPrivateKey,NoPasswordRequired` (Snaffler says nothing of this one) |
| share `SCCMContentLib$` | a content library | Yellow `KeepSCCMShares` for the share; for the stored file `FileLib\ABCD\ABCDEF…`, read under the name of its pointer: Red `KeepCmdCredentials`, Red `KeepPassOrKeyInCode`, the `$password = ` line as the text |
| `…\DataLib\LabApp\Deploy.ps1.INI` | the pointer that led to it | its name, without `.INI`, is on the two lines above after `#_as_#` |
| `…\DataLib\LabApp\Gone.ps1.INI` | a pointer to a file the server has pruned | nothing, and no error line |
| `…\DataLib\LabApp\notes.txt` | in DataLib, and not a pointer | nothing |
| `…\FileLib\ZZZZ\unpointed.kdbx` | in the file library, pointed at by nothing | nothing: the file library is not walked |

The certificate files are made for the lab (self-signed, invented names, valid 2026 to 2040) and
kept in `lab/snaffle/certs/`; the two passwords are `mimikatz` and `Zq8-lab-locked-pw-77`. They
are throwaways and seal nothing.

What the run reads: 19 files, 11.0 KiB in all -- every file a rule relays to content rules, the
five certificate files, and the two pointers; three files a rule names without a relay
(`vault.kdbx`, `admin.kdbx`, `empty.kdbx`) are opened and not read; two are too large; nothing is
written under `-b`.

## How it is checked

`check.sh` runs the classifier on the server from inside the runner image, with the command line
the harness builds, and `compare.py` reads its result file against `golden.tsv`: every line, as
triage, rule, kind and path, and the text around the match. It fails naming each line that
differs, is missing or is extra. The same check runs without a server in `tests/test_shareclass.py`,
on these files held in memory.

1. **The plan's own command line**, no share named, on the server as it is (1a). Two cases of
   host, and the lines are the golden file's for each:
   * *the host refuses to list* -- the classifier asks for the well-known names instead (SYSVOL,
     NETLOGON, ADMIN$, C$ to Z$), SYSVOL and ADMIN$ answer here, and the lines are five;
   * *the host lists its shares* -- all of them walked, and the lines are all 31.

   | Host's answer | Lines |
   |---|---|
   | lists its shares | the golden file, all 31 |
   | refuses to list | Green `ReadableShare` for `SYSVOL` and for `ADMIN$`; `SYSVOL\unattend.xml`; `ADMIN$` (Black `KeepDollarShares`); `ADMIN$\admin.kdbx`; error line "the share list was refused: tried 27 well-known names; can be read: SYSVOL, ADMIN$; there but not listable: none; no answer: none" |

   On the lab's Samba the second case is nearly never served (its RPC worker fails to bind the
   pipe's socket; `samba.sh` says what is known), so 1a shows the first. The check then tries to
   wake the share list (`wake-list.py`) and, if it takes, runs the same command line again (1b)
   for the second case. When it does not take, everything else is still checked and the check
   ends with **exit 2**: right, but the listing case is not shown in that run. **Exit 0** is every
   case shown and every line right; **exit 1** is a line that differs, is missing or is extra, or
   a job that did not end as it should.
2. **Every share named on the command line** (`--shares scripts,Users,SYSVOL,public,ADMIN$,print$,SCCMContentLib$`):
   the golden file, all 31, whichever host it is.
3. **SYSVOL named, and with it a share that is not there** (`--shares SYSVOL,no-such-share`):
   SYSVOL's two lines (its own and `unattend.xml`), and an error file holding only
   "no-such-share: no such share".
4. **A Kerberos login on this server, which is no domain controller** (the lab has no KDC, so
   what it can show is the road to a login as far as impacket goes, and what the run says): with an
   AES key, one error line, "could not log in: the domain controller at <server> did not answer on
   port 88, or the host did not answer: [Errno Connection error (<server>:88)] [Errno 111]
   Connection refused", and no result line; with a ticket and no cache file, "could not log in: no
   ticket: KRB5CCNAME names no file here, and a ticket login is the cache it names". The second
   was wrong first (seen here on 2026-12-12): with no cache file impacket goes on to ask the KDC
   with empty hands, and a file that is no cache came out as a bare unpacking error. A Kerberos
   login against a real domain has not been run from this lab; it needs one.
5. **The same tree over NFS**, when `NFSTARGET` names the lab's NFS server
   (`lab/snaffle/ganesha.sh`: nfs-ganesha 4.3, Debian's package, in a container of its own with
   `/srv` a docker volume and `CAP_DAC_READ_SEARCH`, exporting copies of the tree under the Samba
   share's names -- `/srv/byname/Users` is `Users` to the share rules). The classifier's own command
   line with `nfs://<server>/?privport=1&uid=0&gid=0`: the golden file whole, 31 lines, every one,
   with the path written `host:/srv/byname/share\file` (compare.py brings it to the SMB form), and
   one error line (the directory that cannot be listed). With two exports named and one that is not
   there: the two SYSVOL lines, and one error line about the other. Without `NFSTARGET` the check
   says NFS is not shown and ends with exit 2.

   What it took to get that server up, all silent from the outside (ganesha.sh says it in full): a
   run directory for its pid file, an FSAL block and the vfs module, a port mapper process (which
   listens on nothing without systemd: so the mount daemon is fixed to port 20048, and no port
   mapper answers on 111 -- which is what a firewall that drops 111 looks like, and the client
   falls back to the daemons' usual ports), the export's directory on a volume and the capability
   to open by handle on it.

   What that server showed to be wrong in the client, in order, and each is held by a test now:
   the credential's flavor was written inside its body's length (the server read that length as
   the flavor and closed the connection); the arguments were left off every call (MNT answered
   "garbage arguments"); the listing's entries were read in READDIR's order, without the handle
   field, and the run ran off the end of the second entry; every time was read as three seconds
   and then three nanoseconds, so every last-write time was years off; ACCESS was taken for an
   answer about reading (the server answers it with the LOOKUP bit alone for files it then lets be
   read), where Snaffler opens the file; and the procedure numbers for LOOKUP and READDIRPLUS were
   13 and 16, which are RMDIR and READDIR -- the client never sent 13 (the listing failed first
   each time, and the server's log shows no such call), but on a server exporting read-write it
   would have asked every directory it looked up to be removed. The stand-in server in
   `tests/test_nfsv3.py` parses with its own readers, not the client's, for that reason.
6. **Keeping the files a rule hit, and looking for an account's name**: the command line of run 2
   with `-m <dir> --keep-count 20 --users <file> --user-min-len 6` (no `-l` size limit; what the
   plan passes when it asks to keep files and names accounts; Snaffler's `-m` and `-u`). The users
   file holds `svc_web` and `adm`.
   * the hit lines are the golden file's 31 and one more: Red `KeepDomainUserNames` on
     `scripts\reset.ps1`, which holds `"CORP\svc_web"`. `adm` is under the six characters of
     `DomainUserMinLen` and is not looked for.
   * a third file, `Snaffler_files_<time>.tsv`, one row per file a rule hit -- status, path, size,
     the limit (`0`, unbounded), the rules, where it was kept, its SHA-256, and why if it was not
     kept -- 18 rows, with lines ending CRLF as Snaffler's own files do: all **18 `KEPT`** (several
     rules hit one file, so the rows are fewer than the hits), including `public\big.vmdk`
     (`10485761` bytes, one byte over 10 MiB). Under the keeping directory there are 18 files, each
     at `host/share/path`.
   * kept files are the server's own: the rows' digests for `scripts\web.config`
     (`5272c922ecc01b2ad05879e2c3c3ae859a7d7464b312b4d3f5f6acfddce5685b`) and `public\big.vmdk`
     (`0c2725e0d4ae4ae669bdd6c88b253997198efb67d962d217c52e6cbfd318fe0c`) are checked against the
     digests of the same files read again over SMB with impacket.

   On the limit. Kept files no longer ride inside the job's JSON result as base64: they are
   streamed into the job's hold directory on the runner's disk and fetched by the core through
   `GET /jobs/{job}/files/{file_id}`, then released. Only the disk reserve (2 GiB free) and the
   engagement's file quota bound the pull, so the old 48 KiB `-l` cap is gone (`KEEP_LIMIT = 0`).
7. **A dry run and a listing**, with `--timeout 20 --dry-run --filelist` added to run 2's command
   line. Neither is Snaffler.exe's: they are what the tool the plan ran before (pySnaffler) called
   `-d/--dry-run` and `-l/--filelist`, and here they are long names only, since `-l` is Snaffler's
   own (`-l` on this classifier is the largest file kept) and `-d` is Snaffler's `--domain`.
   * **no file is opened.** The last line is "Dry run: no file was opened. Files listed: 27. Hit
     by name or extension: 5. Would have been read for a rule: 19."
   * 13 lines, each from a name, an extension or a path: six Green `ReadableShare`, Black
     `KeepDollarShares` on `ADMIN$`, Yellow `KeepSCCMShares` on `SCCMContentLib$`, Black
     `KeepPassMgrsByExtension` four times and Red `KeepVMDisksByExtension` once. No line names a
     content rule or `RelayCertByExtension`, and none carries `#_as_#`. Twelve are lines of the
     golden file's, by `compare.py`'s key; the thirteenth is the dry run's own: a content library
     is walked like any directory when nothing is read, so `FileLib\ZZZZ\unpointed.kdbx` is judged
     by its stored name -- a file no pointer names, which a full run never reaches.
   * the error file has one line, the folder that cannot be listed (`public\locked`); a file is
     never an error in a dry run, since none is opened.
   * **the listing**, `Snaffler_filelist_<time>.tsv`, 44 rows ending CRLF: 6 `Share`, 11 `Dir`, 27
     `File`. Each row is kind, path, size, last write, comment. Checked row by row: `web.config`
     with 63 and a time, `empty.kdbx` with 0, `big.vmdk` with 10485761, `public\Windows` (a folder
     the rules keep the walk out of: listed all the same), `public\locked` (listed, not entered),
     the library's pointers `DataLib\LabApp\Deploy.ps1.INI` and its stored file
     `FileLib\ABCD\ABCDEF...` (the stored files are listed by their own names here, where a full
     run lists the pointers and reaches the stored file through them).
   * no kept-files file is written; `--dry-run` with `-m` ends with exit 2 and "shareclass:
     --dry-run opens no file, so it can keep none (-m) ...", before anything is asked of the host.

   pySnaffler's dry run was "enumeration only" and still said what it would have downloaded; this
   one opens nothing, and says how many files a rule would have read (19 here: the scripts, the
   config, the certificates).
8. **An operator's own rule files**, as `--add-rules DIR` (laid over Snaffler's set) and as
   `--rules DIR` (replacing it). Not Snaffler.exe's parity so much as the plan's: the classifier
   has read a rule directory from its first day, and until 2026-12-12 a plan could not hand it
   one. The file holds two rules of the operator's own, in Snaffler's rule-file form:
   `KeepReadmeByFileName` (FileEnumeration, by file name, `readme.txt`, Yellow) and
   `DiscardCertsFolder` (DirectoryEnumeration, Discard, a path containing `certs`).
   * laid over: 27 lines, and `compare.py` against the golden file names exactly what differs --
     MISSING the five Red `RelayCertByExtension` lines under `public\certs` (the operator's rule
     keeps the walk out of that folder), EXTRA one, Yellow `KeepReadmeByFileName` on
     `public\readme.txt`, and no other line changed;
   * replacing: 8 lines -- the seven shares' own Green `ReadableShare` lines and the readme's, and
     nothing else. Seven, not six: `print$` is walked now, because the rule that discards it was
     Snaffler's and Snaffler's rules are gone. The lab's first expectation here was six, and the
     server was right.
   The plan's side of it (`plan.py`, twice more): 21 hits laid over and the readme's hit alone
   when replacing, the command naming `<workspace>/rules`, and each result saying whose rules ran.

   WHOSE RULES THESE ARE, and what the plan does with them, is said where the plan is made
   (`tools/snaffle.py`, "THE OPERATOR'S OWN RULES"): the operator's own, given with the operator's
   token; never the assistant's; read strictly, against what this classifier implements, when the
   plan is made. Snaffler's own 85 rule files pass that reading whole but for one:
   `KeepS3UriPrefixInCode` is a content rule that no relay rule names, so it never runs, here or
   in Snaffler (`tests/test_shareclass.py`).
9. **Pulling a 3 GiB file into a hold (`pullfile.py`)**, when `BIGTARGET` names the lab's big-file
   server (`samba.sh big` and `ganesha.sh big` in one container with `/srv` on a Docker volume and
   `CAP_DAC_READ_SEARCH`, serving `backup` / `/srv/byname/backup` with a 3 GiB sparse file of zeros
   `db-backup-3gb.bak`, `notes.txt` (39 B), and `old/yesterday.txt` (25 B)):
   * **over SMB and over NFS** (`--budget 20 GiB`), four targets (`db-backup-3gb.bak`, `notes.txt`,
     `old\yesterday.txt`, `not-there.bak`): `pulled pulled pulled missing`; `f1` is 3,221,225,472
     bytes to the byte on disk, matching `/dev/zero`, with SHA-256
     `305b66a59d15b252092fbda9d09711230c429f351897cbd430e7b55a35fd3b97`; `f2` and `f3` carry their
     own digests and differ; `f4` is `missing` ("the host has no file at that path").
   * **peak memory**: measured on the 3 GiB pull at **102,576 KiB (~100.2 MiB) in 38 s over SMB**
     (with cyclic `gc.collect()` every 16 chunks in `ImpacketHost.stream`, vs ~330 MiB in 32 s
     uncollected — +6 s wall time for a >3x peak RSS drop, independent of file size) and
     **29,924 KiB (~29.2 MiB) in 12 s over NFS**. The lab check enforces `< 150 MiB` (`153600` KiB)
     over SMB and `< 64 MiB` (`65536` KiB) over NFS.
   * **budget refusal (`--budget 1 GiB`)**: `notes.txt` is pulled (`f1`, 39.0B), then
     `db-backup-3gb.bak` is refused before a byte is read (`f2 no_room`: "the engagement's file
     quota leaves 1.0GiB for this run, the files before it took 39.0B, and the file is 3.0GiB"),
     finishing in ~1 s with nothing written for `f2`.
   * **disk refusal (`--reserve 1 TiB`)**: `db-backup-3gb.bak` is refused before a byte is read
     (`f1 no_room`: "the disk has <free> free and keeps 1.0TiB in reserve, and the file is 3.0GiB").

`check.sh` is run in a fresh container each time and refuses to run twice in one: nothing of an
earlier run may be read as this one's, and the script removes no directory.

`check.sh` then runs the plan's own path (`plan.py`): the runner's job, the tool as the image
carries it, the result files, and the splitting of the result the plan stores -- through the runner
app with its gate and route table faked, since there is no gate container in this lab. First as the
plan is (the job ends `done` with 25 hits or with 3, and `plan.py` says which: the plan keeps what
is at or above its lowest triage, yellow, so the six Green share lines are counted and not kept),
then with the shares named on the plan, which gives the 25. Given the NFS server's address as a
third argument, twice more over NFS with no login (`protocol: nfs`, AUTH_SYS asserting uid 1000):
every export, then the exports named; the job ends `done` with the same 25 hits as over SMB. And
once more with `keep_files`, `keep_max_files: 20` and `user_names: ["svc_web", "adm"]` on the plan
(the lab has no directory to pick accounts from, so they are named): the job ends `done` with 26
hits; the command carries `-m <hold> --keep-count 20 --users <workspace>/users.txt --user-min-len 6`
(no `-l`); `snaffle.files` in the job's result holds 18 metadata rows (no `b64` bytes in the job
result), including `big.vmdk` (10,485,761 bytes); 24 hits say `file_kept: true` naming their
`file_id`; `file_counts` is 18 kept over 18 rows; each file is streamed from
`GET /jobs/{id}/files/{file_id}` and hashed against its manifest digest, then released via
`POST /jobs/{id}/files/release` (returning `404` afterward and removing the hold directory). And
once more as a dry run with a listing (`dry_run`, `file_list`, `timeout_s: 20`): the command carries
`--timeout 20 --dry-run --filelist` and no `-m`; the job ends `done` with 7 hits (the 13 lines less
the six Green share lines); the result says `dry_run` and its stats line is the dry run's; `listed`
holds 44 rows, 6 shares counted, the listing's first rows as the classifier wrote them (`web.config`,
63 bytes). Given the big-file server as a fourth argument, `plan.py` runs `/pullfile` twice: first
with `file_budget_bytes: 20 GiB` (pulling `db-backup-3gb.bak` and `notes.txt`, `not-there.bak`
missing, streaming both whole from the runner endpoint with exact digests and releasing the hold),
and again with `file_budget_bytes: 1 GiB` (`notes.txt` pulled as `f1`, `db-backup-3gb.bak` refused
as `no_room` with the exact quota numbers and never read, `not-there.bak` missing). `plan.py` names
each check that does not hold (`NOT SO: ...`).

Seen on the real server (2026-12-12), and what it showed:
* run 9 and the large-file hold path:
  * **rpcbind v3 `GETADDR` vs v2 `GETPORT` (NFS)**: on the main lab server rpcbind listens on
    nothing (so the client fell back to ports 2049/20048), whereas on the big-file server a real
    rpcbind listens on TCP 111. The first client sent rpcbind v2's four-int mapping to v3's
    procedure 3 (`GETADDR`), which the real mapper rejected with `accept state 4` (garbage
    arguments), while the stand-in test had been written from the same misreading. Fixed in
    `nfsv3.py` to send a proper v3 `rpcb` `GETADDR` (parsing the universal address reply) and fall
    back to v2 `GETPORT` on `PROG_MISMATCH`; verified pulling 3 GiB over live rpcbind + nfs-ganesha
    in 12 s at 29.2 MiB peak RSS.
  * **per-host sub-holds**: multi-host `/pullfile` runs give each host its own sub-hold directory
    under the job's hold before merging ids, preventing a second host's `f1` from overwriting the
    first host's `f1`.
  * **SMB vs NFS peak memory**: over NFS, `pullfile.py` peaks at `29,924 KiB` (~29.2 MiB) for a
    3 GiB file. Over SMB, impacket's `SMB3Connection.getFile` leaves cyclic packet objects (~4 MiB
    garbage per 1 MiB chunk) that originally sawed RSS up to ~330 MiB (in 32 s) before Python's
    cyclic GC ran. Calling `gc.collect()` every 16 chunks in `ImpacketHost.stream()` brought SMB
    3 GiB peak RSS down to `102,576 KiB` (~100.2 MiB, independent of file size) in 38 s (+6 s cost
    for >3x lower peak RSS).
  * **SMB `missing` vs `unreadable`**: impacket's `session.entry()` raises `SessionError`
    (`STATUS_NO_SUCH_FILE` `0xC000000F`, `STATUS_OBJECT_NAME_NOT_FOUND` `0xC0000034`,
    `STATUS_BAD_NETWORK_NAME` `0xC00000CC`) for absent files instead of returning `None`, which
    originally reported missing files as `unreadable`. Mapped those status codes to `missing` while
    keeping `STATUS_ACCESS_DENIED` (`0xC0000022`) and other errors as `unreadable`.
  * **run 6 at its new truth**: 18 files kept (including `big.vmdk`, 10,485,761 bytes, digest
    `0c2725e0d4ae4ae669bdd6c88b253997198efb67d962d217c52e6cbfd318fe0c`), all 18 streamed whole via
    the runner's `/jobs/{id}/files/{file_id}` endpoint and released cleanly.
* run 7 and the plan's dry run, three runs, the third with every case shown (exit 0): the classifier's
  side held each time -- 13 lines, 12 of them the golden file's and one the library's own; 44 rows,
  6 shares, 11 folders, 27 files; the refusal at exit 2. What failed in between was the check's
  own text twice: its test of "the library's own lines" took the share's two lines for the
  library's (their path is the library's), and the plan's check looked for `--timeout 20 --dry-run`
  as neighbours, where the plan's command line puts `--shares` between them.
* run 6 and the plan's keeping run, four runs: exit 0 on the fourth, with every case shown (the
  share list woken from the host by `wake.sh` first). The classifier's side held each time -- 32
  lines, the 31 and the account's; 17 rows `KEPT` and 1 `TOO BIG`; the kept `web.config` with the
  digest of the file read again over SMB -- and the three runs before it failed in the check's own
  text, which is worth the same record:
  * the row test's awk took `TOO BIG` for one field, where the separator is the tab and the status
    has a space in it: fields were counted one short;
  * the kept-files file ends its lines CRLF, so the last field compared with a return on it;
  * dash does not expand a pattern in a redirection (`< /ws/keep/Snaffler_files_*.tsv` is "No such
    file"), where `grep` and `sed` with the same pattern as an argument had worked a line above.
  * the plan's own check counted a hit per file, where several rules hit one file (23 hits for 17
    files), and would not take the lab's empty `empty.kdbx` (0 bytes, digest of the empty input)
    for a file "as large as it says".
  None of these was the classifier's. Two more were, and the tests found them before the lab did:
  a run that could not make its session never ended (the "done" was queued outside the part that
  could fail), and the accounts read from `--users` were held in the variable that holds the
  hosts' names for a Kerberos login, so every such run failed on it.
* the listing case, twice, each time when the share list had been served by a burst of twelve
  requests from twelve containers: `check.sh` exit 0 with the host LISTING its shares -- every
  line equal to the golden file through the plan's own command line (eight lines the first time,
  31 the second, with the engine bundle), and `plan.py`'s first job `done`;
* the refusal case, every other run: the lines under SYSVOL and ADMIN$ (three before the engine
  bundle, five with it), and the plan's first job `done` with three hits;
* run 2, every run: the golden file whole, 31 lines on the real server.

What the real server showed to be wrong in the classifier, and the tests had passed on:
* (before the engine bundle) Samba sends every share name of its list with a NUL at its end, and a
  share asked for by such a name is "not found", so the walk of every listed share failed and
  nothing was found; and the error class impacket's `SMBConnection` raises carries its status
  under another name than the one the by-name probe read, so "no such share" came out as "cannot
  be listed" (a share that is not there answers `STATUS_BAD_NETWORK_NAME` here);
* (the engine bundle's first run) a file was opened with the share's name where impacket wants the
  share's tree id, and under a keyword of the walk's own: three lines were lost and three error
  lines written; a pointer to a pruned file was written as an error, where the server's answer is
  the ordinary one in an old content library; and this server's script had written the twelve
  characters `\\xff\\xfe` in front of the UTF-16 file instead of the two bytes (dash's printf
  does not read `\\x`), so that file had never been UTF-16 with a mark.

In each case the walk's own stand-in in the tests had answered to the wrong call. The stand-ins
now carry impacket's signatures where impacket is called, and the lab is what decides.

Where `golden.tsv` came from: the first run, with the classifier and pySnaffler (the tool the
plan ran before) side by side on the same server. That tool wrote 6 lines, CORVUS's 8, and the 6
were the same, the text around each match included. The two others were the rule set's doing: the
old tool carried a copy of Snaffler's rule set frozen inside its code, `KeepVMDisksByExtension`
is a rule added since, and `KeepPassOrKeyInCode` gained its XML pattern since. Its last column
still says so, line by line. pySnaffler is no longer in the image.

## Adding a file

Put it in `samba.sh`, say here what it should give, run `check.sh` (it fails: the new lines are
extra), look at them, then run `compare.py lab/snaffle/golden.tsv <result> --add-new` to put
them in the golden file, and add the file to the tree in `tests/test_shareclass.py` so that the
rule decision is held down there too.
