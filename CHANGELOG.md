# Changelog

Notable changes to CORVUS. This project has no tagged releases yet; entries collect under
"Unreleased" until a version is cut.

## [Unreleased]

### Added

- Model choice in the Assistant tab: the model of Raven and of the crows is chosen from what the
  provider offers (`core/src/turboharness/model_list.py`, `GET /api/assistant/models`). A model
  that is not on the provider's list is refused on save; where no list can be read the operator
  confirms and the model is saved as unverified, which the tab and the evidence log show. A model
  saved by an earlier version still loads and is reported as not ready until it is corrected.
- Account lockout governor (`core/src/turboharness/lockout.py`): the runner keeps a count, per
  account, of the logins it has sent, and holds every job that logs in to it, below approval. An
  account with no attempt to spare is skipped; jobs on one domain take turns; the count survives
  a restart. The operator can declare a domain's limit in `scope.yaml` (`lockout:`). Tested with
  fakes; not yet run against a real domain controller.
- Dependabot version updates for `core/uv.lock` (uv), `gui/package-lock.json` (npm), the GitHub
  Actions in CI, Dockerfile images (including digest-only pins), and Compose images.
- `SECURITY.md`: private vulnerability reporting, the dependency-update policy, and the pinned
  dependencies that Dependabot cannot track.
