# Snaffler's default rule set, as data

`DefaultRules/` here is the rule set that [Snaffler](https://github.com/SnaffCon/Snaffler)
(SnaffCon) ships in `Snaffler/SnaffRules/DefaultRules/`, copied unchanged from commit
`50ed78372b2cdf6df5a61cfdf6fd49c0d575331f` (the 86 `.toml` files; the repository's own
`unsorted.txt` is not taken). `LICENSE` is Snaffler's licence file from the same commit.

These files are data. They are GPL-3.0, as Snaffler is, and they keep that licence here: they are
not covered by this repository's AGPL-3.0 licence, and they are not part of CORVUS's own code.
`turboharness/shareclass.py` reads them at run time and applies them.

The engine in `shareclass.py` is CORVUS's own. It was written from these rule files and from
Snaffler's behaviour, and it takes no code from pySnaffler, from Snaffler, or from any other port.
The behaviour was read off Snaffler's own source at the same commit, file by file
(`SnaffCore/Classifiers/*.cs`, `TreeWalk/TreeWalker.cs`, `ShareFind/ShareFinder.cs`,
`Snaffler/SnaffleRunner.cs`), and written again: what the engine shares with it is one list.

That list is data, and GPL-3.0 like the rule files: `CERT_PASSWORDS` in `shareclass.py` is the
seventeen passwords Snaffler tries on a certificate file that wants one (`Options.CertPasswords`
in `SnaffCore/Config/Options.cs` at commit `50ed783`), in the engine so that it opens the files
Snaffler opens.
