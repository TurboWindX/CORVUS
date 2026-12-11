# Responder's own configuration file, verbatim

`Responder.conf` is the file `lgandx/Responder` ships, copied unchanged from commit
`424fbe53d6a61824e3c7685fe5f69668721b821e` (Responder 3.2.2.0, `sha256` of the archive
`df06ec0fbe922f0d4d9b80dd8b7a2d2a3bd3c9eb930ac67450846bfc46b15d39`). It is here so the tests
rewrite the file the tool REALLY reads, not a list of keys remembered from it. Upstream's licence
is GPL-3.0-only; the file is data in a test and nothing of it runs.

`tests/test_responder.py` reads it through `tools/responder.py`, which must keep every key it
overrides and fail when the tool changes one out from under it.

`settings.py.txt` and `utils.py.txt` are two more files of that commit, copied unchanged and never
imported or run: `tests/test_responder.py` reads them as text to check that every key
`settings.py` asks the configuration for is in the configuration the harness writes, and that the
two tables the harness reads back are the two `utils.py` creates.
