# Changelog

All notable changes to autom8y-workflows will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- **Gitleaks scans a pull request's own commits, and fails on them.**
  `security-gitleaks.yml` now scans only the change's commits on `pull_request` and
  `merge_group` (`git log <head> ^origin/<base branch>` through `--log-opts`; the event's
  base commit bounds the range only when the base branch ref is missing, since a base commit
  off the base branch would hide commits that land), so a finding already in the base
  history no longer reds every pull request, and a new finding in the change always fails
  the job. A head commit missing from the checkout, or a range with no base at all, fails
  the job; a range with no new commits passes with a notice. Every other event still scans full history. New input `history-scan`
  (`enforce`, the default and today's behavior, or `report`): `report` lists full-history
  findings and passes, for a repository whose history findings are triaged elsewhere.
  `--redact` is unchanged on every scan. Callers pinned to an older sha are unaffected
  until they bump the pin; this repository's own `gitleaks.yml` calls it by path and takes
  it at once.

### Fixed
- **Consumer gate tests the candidate, and proves it** (S-126). On a consumer-gate run, a
  plain `uv run` re-synced the environment to the satellite's `uv.lock` after the candidate
  force-install, so lint and tests could run against the locked SDK version and still pass.
  `satellite-ci-reusable.yml` now sets `UV_NO_SYNC=1` after both force-installs, loads an
  in-process pytest plugin (`-p consumer_gate_candidate`) in both pytest branches, and re-reads
  the candidate after the last `uv run` of the lint and test jobs. The check
  (`.github/scripts/consumer_gate_candidate.py`) requires the wheel's METADATA name and version
  (PEP 503, PEP 440), exactly one wheel, the gate's `<sdk>-manifest.json`, and a
  `direct_url.json` that names the candidate wheel; any mismatch fails the job. A new inputs
  guard fails a run that sets only some of the four candidate inputs. Normal CI (no inputs)
  is unchanged. Satellites take it with the usual two-line pin bump.

### Documented
- **Opt-out from fleet env/secret platformization initiative** (FLEET-workflows, Wave 3).
  `autom8y-workflows` has no runtime env surface: no `.envrc`, no `.env/` dir, no
  `secretspec.toml`, no CLI/service entrypoint. `pyproject.toml` is scoped to the
  YAML-validation test harness only. The 6-layer env loader and `secretspec` profile
  contracts are not load-bearing here. Opt-out rationale and reversibility triggers
  documented in session-local `.know/opt-out-env-secret-platformization.md`
  (gitignored by infra convention). Source handoff:
  `autom8y-asana/.ledge/reviews/HANDOFF-hygiene-asana-to-hygiene-fleet-2026-04-20.md`.

## [1.0.0] - 2026-04-19

### Added
- `test_timeout` input to reusable workflow (`006dc3f`) — prevents unbounded shard hangs
- GitHub App token for cross-repo artifact download in satellite CI (`47bd968`) — resolves OIDC permission failures on governance repo checkout
- GitHub App token for governance repo checkout in test job (`edbc4d2`)
- `conformance-gate` job added to `satellite-ci-reusable.yml` [CHANGE-004] — blocks PRs missing fleet-standard pyproject/ruff config
- `fleet-conformance-gate` composite action [CHANGE-003]
- `validate_pyproject.py` fleet gate script [CHANGE-002]
- `fleet-conformance-spec.yml` conformance specification [CHANGE-001]
- 129 workflow validation tests (`RG-017`)
- `configspec`/`secretspec` validation gate to satellite CI (tectonic)

### Changed
- Spectral lint set to `--fail-severity=error` (warnings no longer fail CI — R-01 escalation compatible)
- Satellite CI permissions hardened, DENYLIST deduplicated, template secrets fixed

### Added (earlier)
- `satellite-ci-reusable.yml` reusable workflow for fleet CI standardization
- `test_splits` input for `pytest-split` sharding [Sprint2-FR1]
- `test_dist_strategy` input for xdist distribution override
