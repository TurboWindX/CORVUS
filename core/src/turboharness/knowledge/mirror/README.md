# Knowledge mirrors

Offline mirrors of external methodology sources, kept as local git clones so the harness has the
material even when the upstream site is down. These are a *different kind* of source from the
structured taxonomy pack in `../data/` (ATT&CK / WSTG / CWE JSON, built by
`scripts/knowledge/build.py`): the mirrors are raw upstream docs, read as reference, not parsed into
the pack.

Each mirror keeps its **own upstream license**, which is **not** covered by the TurboHarness license
(same rule as `../data/NOTICE`). Open the upstream for the authoritative text.

## the-hacker-recipes/  (gitignored — local mirror, not vendored)

- Upstream: https://github.com/The-Hacker-Recipes/The-Hacker-Recipes  (site: https://thehacker.recipes)
- License: **GPL-3.0** (see `the-hacker-recipes/LICENSE`)
- Content: the AD / web / infra recipe tree. Markdown lives under `the-hacker-recipes/docs/src`.
- Pinned at clone: commit `9d434fe` (2026-10-03).

It is **gitignored** (see the repo `.gitignore`): a local clone you can refresh, not content vendored
into this repo. GPL-3.0 permits this local use freely; whether to vendor/redistribute it inside
TurboHarness is an open item (BRAINSTORM §8), so we don't commit it. The nested `.git` is excluded
from the Docker build context (`**/.git` in `.dockerignore`), but the markdown ships into the core
image via `COPY core/src`, so a future offline docs-search MCP can read it in-container.

Clone / refresh:

```sh
# from this directory (core/src/turboharness/knowledge/mirror)
git clone --depth 1 https://github.com/The-Hacker-Recipes/The-Hacker-Recipes the-hacker-recipes
# refresh later:
git -C the-hacker-recipes pull --ff-only
```
