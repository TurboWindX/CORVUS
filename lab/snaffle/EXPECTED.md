# What the lab's share server gives

Every file `samba.sh` serves, and what CORVUS's share classifier writes about it. The rule set is
Snaffler's at commit `50ed783` (the 85 rules the classifier applies), so this table is derived from
those rule files, checked by `tests/test_shareclass.py` on the same files held in memory, and seen
on the real server by `check.sh`, against `golden.tsv`.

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

## How it is checked

`check.sh` runs the classifier on the server from inside the runner image, with the command line
the harness builds (plus `--shares`, because this Samba answers no share list under Docker
Desktop), and `compare.py` reads its result file against `golden.tsv`: every line, as triage,
rule, kind and path, and the text around the match. It fails naming each line that differs, is
missing or is extra. The same check runs without a server in `tests/test_shareclass.py`, on these
files held in memory.

`check.sh` then runs the plan's own path (`plan.py`): the runner's job, the tool as the image
carries it, the result files, and the splitting of the result the plan stores -- through the runner app
with its gate and route table faked, since there is no gate container in this lab. This server
lists no shares, so the plan as it is fails on it with the tool's reason; `plan.py` then names the
shares for it (a shim for the lab only) and the job ends `done` with the eight lines.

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
