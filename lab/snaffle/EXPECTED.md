# What the lab's share server gives

Every file `samba.sh` serves, and what CORVUS's share classifier writes about it. The rule set is
Snaffler's at commit `50ed783` (the 85 rules the classifier applies), so this table is derived from
those rule files, checked by `tests/test_shareclass.py` on the same files held in memory, and seen
on the real server by `side_by_side.sh` (whose full output is `golden.tsv`).

The six files `samba.sh` served first:

| File | Rules that match it | Lines |
|---|---|---|
| `scripts\web.config` | relayed by its extension | Yellow `KeepDbConnStringPw`, the connection string as the text |
| `SYSVOL\unattend.xml` | relayed by its name and extension | Red `KeepPassOrKeyInCode` (the password inside an XML element) |
| `Users\admin\vault.kdbx` | `KeepPassMgrsByExtension` | Black, no text |
| `scripts\reset.ps1` | `RelayPsByExtension` | nothing: the rule wants "password", and the script says `$pass` |
| `Users\admin\vnc.ini` | relayed by its extension | nothing: no rule has `password = ` in an ini |
| `public\readme.txt` | relayed by its extension | nothing |

The edge files added with the classifier:

| File | What it shows | Lines |
|---|---|---|
| `scripts\crlf.ps1` | CRLF line ends and a backslash in the text, written out on one line | Red `KeepCmdCredentials`, Red `KeepPassOrKeyInCode`; the text ends `\r\n` and holds `C:\\temp` |
| `public\empty.kdbx` | 0 bytes | nothing at all |
| `public\big.vmdk` | one byte over 10 MB | Red `KeepVMDisksByExtension`, "Skipped due to file size constraints"; not read |
| `Users\admin\utf16.ps1` | UTF-16 text | nothing: its letters are spaced with NULs and no ASCII rule sees them |
| `public\Windows\System32\x.kdbx` | under a discarded path | nothing: the directory is not entered |
| `public\locked\locked.kdbx` | a directory the login cannot list | one error line with `-e`; the walk goes on |
| share `ADMIN$` with `admin.kdbx` | a dollar share | Black `KeepDollarShares` for the share, Black `KeepPassMgrsByExtension` for the file |
| share `print$` with `driver.kdbx` | a share the rules discard | nothing |

What the run reads: every file a rule names or relays (`reset.ps1`, `web.config`, `crlf.ps1`,
`unattend.xml`, `vault.kdbx`, `vnc.ini`, `utf16.ps1`, `readme.txt`, `admin.kdbx`), nine, 705 bytes
in all; one is too large; nothing is written under `-b`.

## Against the tool it replaces

`side_by_side.sh` runs pySnaffler (through `known_shares.py`, the shares named: this Samba answers
no share list under Docker Desktop) and CORVUS's classifier on the same server, and `compare.py`
reads both. On the run recorded in `golden.tsv`: the old tool wrote 6 lines, CORVUS's 8, and the 6 are the same
(triage, rule, kind, path), the text around each match included. The two others are the rule
set's: the old tool carries a copy of Snaffler's rule set frozen inside its own code, and
`KeepVMDisksByExtension` is a rule added since, while `KeepPassOrKeyInCode` gained its XML
pattern since. `compare.py` fails on any other difference.

## Adding a file

Put it in `samba.sh`, say here what it should give, and add it to the tree in
`tests/test_shareclass.py` if the rule decision is worth holding down.
