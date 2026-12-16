# Plugins

A plugin is your own program, run by CORVUS as a plan: scope-checked, approved by the
operator, sent through the egress lock, recorded in the evidence log. Each plugin is one
directory here, named after the plugin. This directory is mounted read-only into `core` and
`runner` (`TH_PLUGINS_DIR`, `TH_PLUGINS` in `compose.yaml`); everything in it but this file is
untracked.

```
plugins/
  banner/
    manifest.json     what the plugin is, and the SHA-256 of every other file
    playbook.yaml     how it is run
    run.py            the entrypoint (any name; any other files beside it)
```

CORVUS checks that the files are the ones the manifest lists. It does not read your program.

## manifest.json

```json
{
  "id": "banner",
  "version": "1.0.0",
  "author": "Range Team",
  "entrypoint": "run.py",
  "files": {
    "playbook.yaml": "<sha256>",
    "run.py": "<sha256>"
  }
}
```

- `id` is the directory's name: lower-case letters, digits, `-` and `_`, 48 characters at most.
- `files` lists every file in the directory except `manifest.json` itself, by its path with
  forward slashes, with its SHA-256 in lower-case hex. A file that is not listed, a listed file
  that is missing or changed, a link of any kind, or a path that leaves the directory refuses
  the whole plugin.
- The SHA-256 of `manifest.json` is the plugin's digest. It covers every file through the
  hashes above, and it is what an approval names.

To fill in `files`, from inside the plugin directory:

```sh
python3 -c "import hashlib,json,pathlib; print(json.dumps({p.as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(pathlib.Path('.').rglob('*')) if p.is_file() and p.name != 'manifest.json'}, indent=2))"
```

## playbook.yaml

```yaml
id: plugin:banner
title: Banner read
description: Read the banner a service sends on connect.
action_class: active_safe          # passive | auth_traverse | active_safe | intrusive | destructive
inputs:
  properties:
    port: { type: integer, minimum: 1, maximum: 65535, default: 443 }
    mode: { type: string, enum: [fast, full], default: fast }
  required: []
argv_template: ["--host", "{target}", "--port", "{arg.port}", "--mode", "{arg.mode}"]
cleanup_argv_template: ["--undo", "{target}"]   # optional
timeout_s: 120                     # 1 to 3600, for one run
secret_env: BANNER_TOKEN           # optional
output_mode: text                  # text | json
tradecraft:
  when: When a port is open and its service is unknown.
```

**Inputs** are a closed subset of JSON Schema: `string` (`enum`, `pattern`, `minLength`,
`maxLength`), `integer` (`enum`, `minimum`, `maximum`), `boolean`, and `array` of those
(`items`, `minItems`, `maxItems`), each with an optional `description` and `default`. Any other
keyword refuses the playbook, so no constraint you wrote is silently ignored. Nothing is
converted (`"80"` is not `80`), an argument you did not declare is refused, and a `pattern` has
to match the whole value.

**The command** is the entrypoint followed by the rendered tokens, started without a shell.
One template token becomes one argument, whatever the value contains: a space, a quote or a
`$(...)` stays the text it is.

| Placeholder | Becomes |
|---|---|
| `{target}` | one target; the plugin then runs once for each target of the plan |
| `{targets_csv}` | every target of the plan, joined with commas |
| `{arg.<name>}` | the argument: text as it is, a number in decimal, `true` or `false` |
| `{{` and `}}` | a literal brace |

A list argument has to be the whole token (`"{arg.ports}"`) and becomes one argument for each
item. A placeholder has to be fillable: an argument named in a template is either required or
has a default.

An argument value that begins with `-` is read as an option by your program like any other
argument. If that matters, give the input a `pattern`.

**Targets** are addresses or networks. Only the part of the request the scope allows reaches
the command.

**The secret.** `secret_env` names the one environment variable in which the plugin receives
a depot secret (the plan's `credential_id`). There is no placeholder for it, so it cannot
appear in the command, and the runner stars it out of what the plugin prints.

**The entrypoint** has to be executable and begin with an interpreter line
(`#!/usr/bin/env python3`); what it can run is what the `runner` image holds. It runs in an
empty working directory that is erased when the run ends, with `HOME` and `TMPDIR` inside it
and nothing of the runner's own environment. Its standard output and error are kept (512 KiB of
each for a run); with `output_mode: json`, standard output is also parsed.

**Cleanup.** A plugin that changes something on a target declares `cleanup_argv_template`.
Its runs then show under *Left open* until the cleanup has run cleanly with the same targets
and arguments (`run_plugin` with `cleanup: true`).

## Trust

- In a **lab** engagement a plugin that passes the checks above may be proposed as it is.
- In every other engagement an operator must approve the digest first. Open **Scope → Basics & Reset → Plugin approvals**
  for the active engagement. Compare the manifest SHA-256 with the files you reviewed. Confirming a new
  digest replaces any previous approval for that plugin. You can revoke an approval even after removing the files.
  The GUI sends both `engagement` and `digest` from `GET /api/plugins/review` with each change.
  A stale selection returns HTTP 409. The original API also supports approval of the current files on disk via
  `POST /api/plugins/<id>/approve` (operator session). The approval is kept beside the
  engagement's `scope.yaml`, names that one digest, and is withdrawn with
  `POST /api/plugins/<id>/revoke`. Changing any file gives the plugin a new digest, which needs
  a new approval.
- Every plugin plan waits for the operator, in any engagement and at any autonomy level: the
  action class is the plugin's own claim, so it is never what lets a plan run on its own.
- The runner repeats all of it. It reads the plugin itself, starts nothing whose digest is not
  the one the plan was approved with, and applies the same trust rule from the same file.

`GET /api/plugins` (and the brain's `plugin_list`) shows every plugin with its trust in the
current engagement, and every directory that was refused, with the reason.
