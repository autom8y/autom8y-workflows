---
domain: design-constraints
generated_at: "2026-12-26T12:11:44Z"
expires_after: "7d"
source_scope:
  - "./src/**/*.py"
  - "./app/**/*.py"
  - "./pyproject.toml"
generator: theoros
source_hash: "gitidx-v1:c1300a0154b7e85f0baf437a79a629f30c7fcf30fd02d1cecf861f3fb5fd95b5"
source_commit: "e07b14e57fd38db6ca411815502231b77c4d464f"
evidence_hash: "gitidx-v1:1521157ebdb5d352eee77903ccbdf75f77f02fef23e739f0a79969ff94555945"
anchor_source: "stamp-pin"
stamp: {pin_id: "8306de8194b33476", pin_commit: "e07b14e57fd38db6ca411815502231b77c4d464f", body_sha256: "eaa645a61747cc77aabe04b9836400ac3cceca97089617ee9371bacba7cbbe48"}
confidence: 0.5
format_version: "1.0"
update_mode: "full"
incremental_cycle: 0
max_incremental_cycles: 3
---

# Design Constraints

## TENSION-001: The caller must pass the same workflow SHA twice (`uses:` pin and `autom8y_workflows_sha`)

Type: missing platform primitive, worked around by an input. Location: `.github/workflows/satellite-ci-reusable.yml:309-312` (required input), read at lines 394, 1058, 1980, 2707, 3052, 3508 and 3894.

Current state: scripts, policy and the conformance spec are checked out from this repository at `inputs.autom8y_workflows_sha`. The caller must keep it equal to the SHA in its `uses:` line. Ideal state: the reusable workflow finds its own commit. Why the current state persists: two context-based attempts failed. `github.action_ref` resolved to the checkout action's own SHA, and parsing `github.workflow_ref` failed on pull requests. The explicit input was chosen because it does not depend on the event.

Naive fix that breaks: going back to a context variable, or passing `github.sha`, which is the caller's own commit. Resolution cost: high; every satellite caller changes. A satellite pin bump is always a two-line change.

Evidence: Commits f2fc0a9 (action_ref), 0350743 (workflow_ref), c88caab (input; names the pull_request failure). satellite-ci-reusable.yml:309-312.

## TENSION-002: The in-CI lock-sources job is a signal, not the gate

Type: dual system. Locations: job `lock-sources` in `.github/workflows/satellite-ci-reusable.yml:315-419`, and `.github/workflows/lock-sources-required.yml`.

The same check runs in two places. The job inside satellite CI takes its script and policy at a SHA the caller supplies, so a pull request in a satellite can change what is checked. The file says so itself (`NOT THE GATE`, line 358). The standalone wrapper is meant to be named by an organisation ruleset at a pinned commit, outside the satellite's control. `--require-canonical-on-main` catches an honest off-main pin but not a hostile commit, which carries its own runner.

Trade-off: the in-CI copy gives fast feedback and lets every other job depend on it; only the wrapper can be a security boundary. The two jobs must stay identical except for the canonical ref, and a test holds this. Do not merge them, and do not describe the in-CI job as enforcement. Whether the ruleset exists is not visible in this repository (UNVERIFIED).

Evidence: satellite-ci-reusable.yml:315-419; lock-sources-required.yml:4-32; .github/scripts/run_lock_sources.py:17-29; tests/test_check_lock_sources.py:1935-1936.

## TENSION-003: Helper scripts are embedded as heredoc copies inside workflow YAML

Type: duplication forced by the platform. A called workflow does not bring its repository's files with it, so scripts are pasted into `run:` blocks.

Copies:
- `.github/scripts/consumer_gate_candidate.py`: 2 copies, `.github/workflows/satellite-ci-reusable.yml:586` and `:1504`. Refresh with `python3 .github/scripts/embed_consumer_gate_candidate.py`; `--check` exits 1 on drift.
- `scripts/lab_runner_form_lint.py`: 1 copy, `.github/workflows/security-lab-runner-lint.yml:26`. No refresh script was found; edit both. A test compares them.
- The retained-cache scanner: 5 copies in `satellite-ci-reusable.yml` (lines 1281, 2429, 2859, 3234, 3612).

Edit the canonical file first, then refresh the copies. The lint script must not contain a literal dollar-double-brace sequence, because GitHub would evaluate it inside the heredoc; the script builds that text from two pieces. Ideal state: a pinned sparse checkout, as the lock-source and account-binding scripts already use. Cost: medium, since embedding pins the helper by the workflow commit itself, without relying on TENSION-001.

Evidence: embed_consumer_gate_candidate.py --check printed '2 copies match'. The 5 scanner copies in satellite-ci-reusable.yml hash identically. scripts/lab_runner_form_lint.py:191-193; tests/test_lab_runner_form_lint.py:57-68; tests/test_workflow_validation.py:1017-1033.

## TENSION-004: `validate-env-injection` resolves in the caller's checkout, not here

Type: vendored-replica drift. Location: `.github/workflows/satellite-ci-reusable.yml:2040`, `:2800`, `:3136`, `:3592`.

These steps use `./.github/actions/validate-env-injection`. In a reusable workflow a `./` step path resolves against the caller's workspace. So a satellite that sets `test_env`, `convention_check_test_env` or `spec_check_env` needs its own copy of the action, and that copy's denylist is what runs. Editing `.github/actions/validate-env-injection/action.yml` here does not by itself change any satellite.

The same problem was fixed for the conformance gate by checking out this repository at the pinned SHA (`satellite-ci-reusable.yml:3890-3902`). The env action was not moved. Tests check that the local path is used, so moving it also means editing `tests/test_workflow_validation.py:659-679`. Ideal state: the same canonical checkout. Cost: medium, coordinated.

Evidence: Commit f2fc0a9 states that `./...` resolves against the satellite's checkout and calls it the drift vector. satellite-ci-reusable.yml:2040, 2800, 3136, 3592 versus 3890-3902; tests/test_workflow_validation.py:659-679. Which satellites hold a copy: UNVERIFIED.

## TENSION-005: Repeated blocks in the satellite workflow (missing abstraction)

Type: under-abstraction. File: `.github/workflows/satellite-ci-reusable.yml` (4043 lines).

Clusters:
- `Require lock-sources success`: 12 copies, one per dependent job.
- CodeArtifact token fetch with retry: 5 copies. Four are identical; the test job's (line 2001) has no package-fetch branch because it needs the S3 object only the ci-read role grants.
- Account pin checkout and bind: 5 copies.
- `package_fetch_role` allow-list: 4 copies (lines 1036, 2685, 3030, 3486).
- The retained-wheel repository list: 15 occurrences, in 5 `prune-cache`, 5 `save-cache` and 5 scan conditions.
- Candidate wheel force-install: 2 copies (lines 1162, 2228).

Maintenance burden: a fix made in one copy is easily missed in another. That has happened: the `--all-extras` constraint fix went to lint first and the test job kept the gap until a later commit. Candidate abstractions: a composite action for package login and one for the retained-cache policy, each called from a canonical checkout and not by a `./` path (see TENSION-004). Until then, search for every copy before editing any.

Evidence: Pattern counts and block hashes over satellite-ci-reusable.yml. Lines 2256-2262 record the missed copy; commits 09a13ea and follow-up c824da5. Commit a0fbe06: 'Keep them identical on any later edit.'

## TENSION-006: The deploy role stays on integration, and the older App pair stays on semantic-score

Type: incomplete least-privilege migration.

- `integration` assumes `github-actions-deploy` unless the caller sets `package_fetch_role` (`.github/workflows/satellite-ci-reusable.yml:2722-2749`). Its tests may reach live AWS beyond package fetch, which `github-actions-ci-read` does not grant. Other AWS jobs use ci-read by default.
- `semantic-score` still mints from `APP_ID` / `APP_PRIVATE_KEY` (lines 3766-3776) because the `a8` repository is outside the read-only App's installation. The other three App steps use the `CI_READ_APP_*` pair.

Do not switch either one as a tidy-up. The first needs each caller's integration tests checked; the second needs the App installation widened. Tests pin which jobs may name the App pair. Cost: coordinated, partly outside this repository.

Evidence: satellite-ci-reusable.yml:23-26, 2722-2749, 3766-3776; App pair uses at lines 499, 3395, 3770, 3961. Commits 5ca74cd, 2dd0735 and 3346cd2.

## TENSION-007: Three runner inputs with different scopes, gated by event

Type: naming and overlap. Locations: `.github/workflows/satellite-ci-reusable.yml:256-299`, used at lines 1415, 1451, 2566 and 3841.

`runner_size` picks a hosted size for the test job. `test_runs_on` moves test and `coverage-aggregate`. `keyless_runs_on` moves only `matrix-prep` and `conformance-gate`. The last two apply on `pull_request` only; every other event falls back to a hosted runner. The security workflows use a fourth style, `runs_on`, with no event gate.

`coverage-aggregate` follows `test_runs_on` although it looks keyless, because shard coverage data records absolute paths and the source must sit at the same path. Do not move it to `keyless_runs_on`, drop the event gate, or accept a JSON label list again. Tests evaluate these expressions. Ideal state: one routing input; cost: a caller migration plus the lint's own list of runner inputs.

Evidence: satellite-ci-reusable.yml:256-299, 1415, 1451, 2565-2566, 3841; commit 32e8394; security-gitleaks.yml:28-37; scripts/lab_runner_form_lint.py:253.

## TENSION-008: The lab-runner lint is mid-transition between route forms

Type: migration in progress. Location: `scripts/lab_runner_form_lint.py:9-68` and `:193-237`.

The literal-label form is preferred: the variable only turns the route on or off. The allow-list form is still accepted, but there the variable's value is the runner label. The short plain form is retired and reads RED. The changelog says the allow-list form goes the same way once no caller uses it.

Constraint: removing a form breaks a caller when it moves its pin, so callers must change their route lines first or in the same change. The label sets live in the script on purpose, never in a repository variable. The lint finds drift in workflow text; its docstring says it is not the boundary that keeps untrusted code off a runner. Cost to finish: coordinated.

Evidence: lab_runner_form_lint.py:9-68, 193-237; CHANGELOG.md:47-56; commit dbe1b7b.

## TENSION-009: Versioning policy and actual practice differ

Type: documentation against practice. `CONTRIBUTING.md:8-42` defines semantic version tags, says a new required input is a breaking change, and requires a release entry per tag. The tags are `v1.0.0` and two `v0-gitleaks-*` hotfix tags. Since `v1.0.0` a required input was added and the changelog's Unreleased section marks a BREAKING lint change, with no major tag.

In practice the commit SHA is the contract, and satellites move by reviewed pull requests. The automatic pin bumper was tried and retired after failing with 403; making it work would have meant widening the App's permissions. Do not restore it as a convenience. When a change breaks callers that move their pin, say so in the changelog, since no tag will signal it.

Evidence: git tag -l; CONTRIBUTING.md:8-42, 51-70; CHANGELOG.md:8, 47; commits c88caab, 07c26ad and 6f781db.

## TENSION-010: Prose in the README and workflow comments describes retired mechanisms

Type: stale documentation that misleads an editor.

- `README.md:13-24`: the usage example leaves out the required `autom8y_workflows_sha` input.
- `README.md:38-73`: says lint and test mint the cross-repository token from `APP_ID` / `APP_PRIVATE_KEY`, and names `contract-tests` and `fleet-schema-governance` jobs. The token is now minted only in `candidate-wheel` from the `CI_READ_APP_*` pair, and those two jobs do not exist in the workflow.
- `.github/workflows/satellite-ci-reusable.yml:3868-3889`: says the SHA is parsed from `github.workflow_ref`; the step at line 3894 uses the input.
- `.github/workflows/satellite-ci-reusable.yml:13`: shows `@main`, while the guidance is a SHA pin.

Trust the YAML over this prose. Cost: low, documentation only.

Evidence: README.md:13-24, 38-73; satellite-ci-reusable.yml:13, 309-312, 421-513, 3868-3894; commit 9d9a5d4 moved the token out of lint and test.

## LOAD-BEARING-001: Dependent jobs run after a lock-sources failure in order to fail

Location: every dependent job in `.github/workflows/satellite-ci-reusable.yml`; reason at lines 320-330.

Each job uses `!cancelled()` and a first step that exits 1 unless `lock-sources` succeeded. It looks wasteful. A plain `needs:` would skip the job, and a skipped job can satisfy branch protection. The test job does the same for lint failure (lines 1447-1449 and 1934-1938), and falls back to one shard if `matrix-prep` failed.

Naive fix that breaks: removing `!cancelled()` or the guard step, which can let required checks pass as skipped. Safe change: keep the guard as the first step in all 12 dependents and update `tests/test_check_lock_sources.py`. This is a security boundary. Known residual, recorded in the file: a cancelled run never starts the dependents.

Evidence: satellite-ci-reusable.yml:320-330, 1447-1449, 1459-1460, 1934-1938; 12 guard steps counted; commit 678cc45.

## LOAD-BEARING-002: Explicit `--no-sources` on every uv call

Location: every `uv sync`, `uv run`, `uv export` and `uv pip install` in `.github/workflows/satellite-ci-reusable.yml`.

Satellites point `[tool.uv.sources]` at editable local paths that do not exist in CI. The flag makes uv use the registry sources. Replacing it with a job-level `UV_NO_SOURCES` variable was tried and did not work with the uv version in use then; the variable was later removed as dead. Keep the flag on each command, and add it to any new uv step.

Evidence: Commits 5718454, a719b0f, 8b5ba88 ('UV_NO_SOURCES env var is not recognized by uv') and d1ca0a1; satellite-ci-reusable.yml:1141, 1215, 2217.

## LOAD-BEARING-003: Candidate wheel install, constraints and `UV_NO_SYNC`

Location: `.github/workflows/satellite-ci-reusable.yml:1162-1212` and `:2228-2269`; proof steps at lines 1260-1266 and 2349-2379.

The consumer gate tests a satellite against an unpublished SDK wheel. Four details matter:
- `--all-extras` on the export: without it, extras-only packages re-resolve freely.
- `--no-emit-workspace`: workspace members export as `file://` lines that uv rejects as constraints.
- Export errors are not hidden: a partial constraints file must fail the step.
- `UV_NO_SYNC=1`: a plain `uv run` re-syncs to the lock and silently replaces the candidate, so the gate would pass on the old version.

A pytest plugin and a final re-read prove the candidate was the one tested. Safe change: edit both jobs together and run the consumer-gate tests, which check each of these properties by removing it.

Evidence: satellite-ci-reusable.yml:1173-1212, 2239-2269; CHANGELOG.md:109-119; commits 646b8f8, 09a13ea, 20e55f4, c824da5, 05a19be; tests/test_workflow_validation.py:1006-1290.

## LOAD-BEARING-004: Pinned database extension steps skip silently for every caller but one

Location: `.github/workflows/satellite-ci-reusable.yml:2045-2214`.

The steps run only when the caller has `scripts/ci_fetch_pinned_mysql_scanner.sh`. For that caller they fail closed on an unknown platform, empty URL, missing file or wrong hash, because a fallback to the unpinned extension brings back a crash the pin was made to remove. There is deliberately no `restore-keys`, and the expected hash is not handed to the caller's script, so two pins stay independent.

Naive fixes that break: adding `restore-keys`, passing the hash to the script, or making a missing file a warning. Renaming the caller's script turns every step off without an error. `tests/test_d1_vendor_pin.py` covers the blocks.

Evidence: satellite-ci-reusable.yml:2045-2214; commits 9c0f9ca, 008fb31 and ea5f06b.

## LOAD-BEARING-005: The aggregate coverage gate depends on several small settings

Location: `.github/workflows/satellite-ci-reusable.yml:2385-2399` and `:2559-2638`.

The gate did not work end to end when first added. Each of these settings fixes one cause: `include-hidden-files: true` (the data file is a dotfile), one download folder per shard (all files share a name), a checkout at `github.sha` (the report re-reads source at recorded absolute paths), no `--include` filter, `coverage>=7,<8`, and `if-no-files-found: error`. Removing one can stop the gate or make it measure too little. Change them only with a real sharded run to confirm.

Evidence: Commit 8685fc8 lists four stacked causes and the hardening; satellite-ci-reusable.yml:2391-2399, 2571-2623, 2631-2636.

## LOAD-BEARING-006: Account binding before any role assumption

Location: `.github/scripts/bind_aws_account.py`, called at `.github/workflows/satellite-ci-reusable.yml:1070`, `:1992`, `:2719`, `:3064` and `:3520`.

`vars.AWS_ACCOUNT_ID` resolves to the caller's variables, and a repository variable outranks the organisation's. The step compares its hash with the pin in `.github/lock-sources/policy.json` before an OIDC token is requested. It looks redundant with the lock-sources job but protects a different act. Keep it ahead of the credentials step in any new job that assumes a role. An account change needs a reviewed policy change, then a pin bump in every satellite. Security boundary.

Evidence: bind_aws_account.py:4-11; satellite-ci-reusable.yml:1050-1071; commit faa7bea.

## Evolution constraints: changeability by area

| Area | Rating | Why |
|---|---|---|
| Repository visibility (public) | frozen | Public callers cannot use a private repository's reusable workflows (`README.md:28-32`). |
| Existing input names in `satellite-ci-reusable.yml` | migration | They are the callers' contract. `governance_repo_root` is retired but kept defined so old callers do not fail (lines 301-306, 1944-1954). |
| New optional input, default off | safe for callers | The pattern used throughout; the default must leave behaviour unchanged. |
| Lock-source runner, checker, policy | coordinated | Two entry points and their tests; satellites get changes only on a pin bump. |
| `.github/lock-sources/policy.json` rows | coordinated | A renamed satellite is refused as a near match until its row changes. |
| Lab-runner lint rules | migration | A stricter rule fails callers when they move their pin (TENSION-008). |
| `fleet-conformance-spec.yml` | coordinated | A stricter floor fails satellites at their next pin bump. |
| Embedded helpers | coordinated | Canonical file plus every copy (TENSION-003). |
| The repository's own callers (`gitleaks.yml`, `zizmor.yml` and similar) | takes effect at once | They call by local path, not by SHA. |
| Spectral pins (`satellite-ci-reusable.yml:3414-3436`) | hold | `spectral-rulesets` 1.22.3 crashed on OpenAPI 3.1 and broke satellites with no code change; raise it only after checking a fixed release. |
| `templates/` | safe here | Copied by hand; existing copies do not update. |

Evidence: README.md:28-32; satellite-ci-reusable.yml:301-306, 1944-1954, 3414-3436; run_lock_sources.py:50-69; CHANGELOG.md:102-106; .github/workflows/gitleaks.yml:19; commits cbc3c58 and dbe1b7b.

## RISK-001: Much of the test suite is not run by this repository's CI

Missing guard: CI wiring. `.github/workflows/ci.yml` names test files one by one. It does not run `tests/test_validate_pyproject.py`, `tests/test_cache_credential_scan.py`, or most of `tests/test_workflow_validation.py`; from that file only the three consumer-gate classes run. Left out are the checks for SHA pins, checkout credentials, timeouts, permissions, input descriptions and template hardening. `tests/test_consumer_gate_uv_offline.py` is left out on purpose.

A new test file does nothing in CI until a job names it. Recommended guard: a job that runs the whole suite, or a test that every test file is named in `ci.yml`. Until then, run the full suite locally before a change. Related: TENSION-003, TENSION-005.

Evidence: .github/workflows/ci.yml:49-188 (lines 75, 95, 112, 129, 150-154, 171 and 188 are all the test commands); class list in tests/test_workflow_validation.py:158-1446. Whether the unwired tests pass now: UNVERIFIED, not run.

## RISK-002: Coverage ratchet deadlines are not enforced

Missing guard: expiry. `fleet-conformance-spec.yml:52-64` gives two repositories a lower coverage floor with deadlines of 2026-07-01 and 2026-06-15. `validate_coverage` puts the deadline in a WARN message and never compares it with the date. Both deadlines have passed and the lower floors still apply.

Recommended guard: fail, or warn differently, once a deadline is past. That would turn satellites red on their next pin bump, so agree new dates first.

Evidence: fleet-conformance-spec.yml:52-64; .github/actions/fleet-conformance-gate/validate_pyproject.py:175-203; no ratchet reference in the test files searched.

## RISK-003: The convention check can pass without checking anything

Missing guard: silent fallback. In `.github/workflows/satellite-ci-reusable.yml:3189-3227` the pytest run ends in `|| true` with tracebacks off, exporter errors are swallowed (lines 3176-3180), and zero collected spans gives only a warning. The job can pass when the tests failed or the filter matched nothing. Spans whose name has no dot are left out of the failure count by design.

Recommended guard: fail on zero spans when the caller has turned the check on, and report the pytest exit code. Similar soft spots: advisory mypy ends in `|| true` (line 1230), and the coverage upload does not fail the job (line 2422). Both are deliberate.

Evidence: satellite-ci-reusable.yml:3173-3227, 1228-1230, 2417-2422; commits 094fa67 and 9ab5eb7.

## RISK-004: Caller inputs are pasted into shell and the env denylist is short

Missing guard: input handling. Several inputs go straight into `run:` scripts, among them `test_extras`, `mypy_targets`, `test_markers_exclude`, `test_ignore`, `convention_check_test_filter`, `openapi_spec_path` and `spec_check_validate_script`. The workflow assumes callers are trusted. Newer steps read values through `env:` instead; follow that for new inputs.

The env action's denylist covers `GITHUB_`, `ACTIONS_`, `RUNNER_`, `AWS_`, `UV_INDEX_`, `PATH`, `HOME` and `SHELL`. It does not cover `PYTHONPATH`, `PYTEST_ADDOPTS`, other `UV_` names or `LD_PRELOAD`. A malformed line is printed whole in the error, so a value could reach the log. Related: TENSION-004, which decides whose denylist runs.

Evidence: satellite-ci-reusable.yml:1141, 1226, 2283, 2328, 3194, 3444, 3605 versus 1036-1048; .github/actions/validate-env-injection/action.yml:24-36.

## RISK-005: The synthetic-coverage template carries patterns the shared workflow has left behind

Location: `templates/aegis-synthetic-coverage.yml.template`.

The template runs on pull requests with `github-actions-deploy` (line 50), does not bind the account, fetches the package token with no retry (lines 53-60), and calls `uv sync` and `uv run` without `--no-sources` (lines 67, 73, 92). The shared workflow moved its pull-request jobs to `github-actions-ci-read` and notes that deploy is due to stop trusting pull requests, at which point a pull-request run of this template would fail to sign in.

Recommended guard: bring the template in line before copying it again. Copies already in satellites do not update from here. Related: TENSION-006, LOAD-BEARING-002, LOAD-BEARING-006.

Evidence: templates/aegis-synthetic-coverage.yml.template:18-22, 47-73, 92; satellite-ci-reusable.yml:23-26 and 2726-2731; commit 12e7b76.

## RISK-006: Some CI tools are fetched without a content hash

Missing guard: supply-chain pinning. Actions are pinned by SHA and the gitleaks download is hash-checked, but `.github/workflows/ci.yml:26` pipes a tagged actionlint install script into bash, `.github/workflows/satellite-ci-reusable.yml:3866` installs `pyyaml` with no version, line 2607 installs a coverage range, and line 1234 runs semgrep at whatever version resolves.

The actionlint case was reviewed and accepted as low risk. Floating dependencies have already caused an outage here (the Spectral rulesets). Recommended guard: pin exact versions, starting with `pyyaml` in the conformance gate, which is on by default for every satellite.

Evidence: ci.yml:26; satellite-ci-reusable.yml:1234, 2607, 3414-3436, 3866; .ledge/reviews/qa-si-1-self-ci.md, finding AF-1.

## RISK-007: Retained cache safety relies on an unconfirmed step order

Missing guard: confirmation of third-party behaviour. For the listed private repositories, a scan runs before setup-uv's post-job cache save and fails the job if it finds a credential. That a failed scan leaves nothing saved depends on setup-uv's own post-step condition, which the commit says had not been read. A listed repository that opts in is relying on that.

Recommended guard: read the pinned setup-uv version's post-step condition, or confirm with one failing run, and record the answer beside the scan. Related: TENSION-005 (the repository list is repeated 15 times).

Evidence: Commit a0fbe06, 'Notes for whoever merges'; satellite-ci-reusable.yml:1025-1029 and 1276-1280. Whether later work confirmed it: UNVERIFIED.
