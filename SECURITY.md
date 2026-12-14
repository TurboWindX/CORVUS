# Security policy

## Supported versions

CORVUS is maintained on the `main` branch. There are no tagged releases, so security fixes land on
`main`; only the current `main` is supported.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability.

Use GitHub's private vulnerability reporting: **Security** → **Advisories** → **Report a
vulnerability**. Include the affected component (core, GUI, runner image, assistant), the version or
commit, reproduction steps, and the impact you believe it has. If private reporting is not enabled
for the repository, a maintainer should enable it under **Settings** → **Code security** before a
report is filed.

CORVUS is an offensive security harness. A report about intentional behaviour on an authorized
target is not a vulnerability; a report about the harness itself (for example, an approval,
scope, egress or evidence control that can be bypassed) is.

## Dependency updates and advisories

`.github/dependabot.yml` covers the dependencies that have a manifest or lockfile.

| Kind | Where | Dependabot ecosystem | Version updates | Security updates |
| --- | --- | --- | --- | --- |
| Python packages | `core/pyproject.toml`, `core/uv.lock` | `uv` | yes | yes |
| npm packages | `gui/package.json`, `gui/package-lock.json` | `npm` | yes | yes |
| GitHub Actions | `.github/workflows/` | `github-actions` | yes | yes |
| Dockerfile images | `core/Dockerfile` | `docker` | yes (including digest-only) | no |
| Compose images | `compose*.yaml`, `lab/*/compose.yaml` | `docker-compose` | yes (including digest-only) | no |

`lab/pivot/Dockerfile` builds only from the repository's own `th-pivotlab-tools` image, so it has no
external base image to update.

Cadence: weekly, Monday 06:00 UTC. Minor and patch updates are grouped per manifest; major updates
open as individual pull requests. An image update is grouped per ecosystem, because a digest-only
change has no semver type.

### Advisories for lockfile dependencies

Dependabot alerts and Dependabot security updates are repository settings; they are not configured
by `dependabot.yml`. With both enabled, an advisory appears in **Security** → **Dependabot alerts**
and GitHub notifies people watching the repository; the chosen default is that security updates
open a **pull request**, not an issue, so CI (`.github/workflows/ci.yml`) tests the bump before it
is merged.

Enable them once with an account that administers the repository:

```sh
gh api --method PUT repos/{owner}/{repo}/vulnerability-alerts
gh api --method PUT repos/{owner}/{repo}/automated-security-fixes
```

To receive issues instead, native Dependabot cannot open issues. It needs a scheduled workflow that
runs an advisory scanner (for example OSV-Scanner) over the lockfiles and opens or updates one
issue; that is a separate choice.

### Image advisories

GitHub does not support Dependabot *security* updates for the `docker` or `docker-compose`
ecosystems (only version updates). The weekly digest pull requests are therefore how a base or tool
image move is surfaced; when reviewing one, read the image publisher's security notes for the
version between the two digests. The image contents are not in a manifest that Dependabot's
advisory database can match.

## Not covered automatically

These are pinned, but not in a form Dependabot tracks. They do not get a pull request or an advisory
alert by themselves.

- **Distribution packages installed with apt** in `core/Dockerfile` and `lab/pivot/Dockerfile`
  (nmap, nftables, openvpn, wireguard-tools, openssl, hashcat, OpenSSH, build tools, and so on).
  They follow the base image's distribution channel. A digest update of the base image is the
  moment they move; rebuild and review that pull request. The `lab/pivot` image says explicitly
  that it floats with the distribution.
- **Python tools installed with `pip install` inside a `RUN` line**, outside `uv.lock`:
  `uv==0.13.15`, `certipy-ad==5.1.0`, `impacket==0.13.1`, `dnspython==2.9.2`,
  `ldap3-ad-auth==0.1.1`, `msldap==0.5.15`, `mitm6==0.3.0`, `aioquic==1.9.3`, `pyasn1==0.6.5`,
  `netifaces==0.11.0`, `bloodhound-ce==1.9.1`. They are kept in isolated virtualenvs and are not
  part of the core's `uv.lock`; Dependabot has no manifest to read. Treat each pin as reviewed when
  the image is changed and check the project's advisories at that point.
- **Source archives pinned by commit and SHA-256**: Claude Code (`2.1.332` installer), OpenAI Codex
  (`rust-v0.177.3`; before moving it, run `core/scripts/codex_fence_check.py`, see
  `docs/architecture.md`, "Moving the Codex CLI pin"), the Google Antigravity CLI (`1.5.30`; before
  moving it, run `core/scripts/agy_fence_check.py`, see `docs/architecture.md`, "Moving the
  Antigravity CLI pin"), caveman (also pinned as a Git `ref` in `operator/.claude/settings.json`),
  krbrelayx, `renameMachine.py` from the impacket PR, adidnsdump, pyGPOAbuse, Responder, ligolo-ng
  (`v0.9.3`, proxy and agent), and `rockyou.txt`. A checksum proves the bytes have not changed; it
  says nothing about a newer upstream version or an advisory. These need a manual version review.
- **`skills-lock.json`**: GitLab-hosted Claude skills pinned by commit. Dependabot has no ecosystem
  for this file; refresh it with the skill installer and review the new commits.
- **`ollama/ollama:latest`** in `compose.yaml`: floating tag, no version to update. Pinning it to a
  version would put it under the `docker-compose` entry above.
- **Images built from this repository** (`th-pivotlab-tools`, `th-pivotlab-jump`, `th-vpnlab-tools`)
  and internal Dockerfile stage references (`FROM base`, `FROM tools`, `FROM assistant-base`) are
  not external dependencies, so they are not looked up; the Compose entries ignore the local names.

Pull requests from Dependabot are still subject to the normal approval rules in the repository;
merging one is a product change and should be reviewed and tested like any other.
