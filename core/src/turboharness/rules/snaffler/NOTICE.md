# Snaffler's default rule set, as data

`DefaultRules/` here is the rule set that [Snaffler](https://github.com/SnaffCon/Snaffler)
(SnaffCon) ships in `Snaffler/SnaffRules/DefaultRules/`, copied unchanged from commit
`50ed78372b2cdf6df5a61cfdf6fd49c0d575331f` (the 86 `.toml` files; the repository's own
`unsorted.txt` is not taken). `LICENSE` is Snaffler's licence file from the same commit.

These files are data. They are GPL-3.0, as Snaffler is, and they keep that licence here: they are
not covered by this repository's AGPL-3.0 licence, and they are not part of CORVUS's own code.
`turboharness/shareclass.py` reads them at run time and applies them.

The engine in `shareclass.py` is CORVUS's own. It was written from these rule files and from
Snaffler's documented behaviour, and it takes nothing from pySnaffler or from any other port.
