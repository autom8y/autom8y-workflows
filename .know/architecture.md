---
domain: architecture
generated_at: "2026-12-26T12:10:15Z"
expires_after: "7d"
source_scope:
  - "./src/**/*.py"
  - "./app/**/*.py"
  - "./pyproject.toml"
generator: theoros
source_hash: "gitidx-v1:c1300a0154b7e85f0baf437a79a629f30c7fcf30fd02d1cecf861f3fb5fd95b5"
source_commit: "e07b14e57fd38db6ca411815502231b77c4d464f"
evidence_hash: "gitidx-v1:3956f6fbb0e8026899f853b4725f53338e9062395c555acd20df208a478a5c7e"
anchor_source: "stamp-pin"
stamp: {pin_id: "d762747a0dc1ed01", pin_commit: "e07b14e57fd38db6ca411815502231b77c4d464f", body_sha256: "d867770ac837c4be7f066785ab2510d2ec52b59237a82402729e459642d0454d"}
confidence: 0.5
format_version: "1.0"
update_mode: "full"
incremental_cycle: 0
max_incremental_cycles: 3
---

# Architecture

This repository ships GitHub Actions workflows that other repositories call. It has no runtime application: the Python here is either gate logic that workflows run, or tests. `pyproject.toml:4` calls the project "Test infrastructure for autom8y-workflows reusable GitHub Actions workflows".

## Structure: three kinds of workflow

| Kind | Files | How it starts |
|---|---|---|
| Callable product | `satellite-ci-reusable.yml`, `security-*.yml` | `workflow_call` only (`.github/workflows/satellite-ci-reusable.yml:42-43`, `.github/workflows/security-gitleaks.yml:3-4`) |
| Self-use wrappers | `gitleaks.yml`, `zizmor.yml`, `dependency-review.yml`, `scorecard.yml`, `trufflehog-scan.yml` | push, pull request or schedule here; each calls its `security-*` twin by local path (`.github/workflows/gitleaks.yml:19`) |
| Standalone gate | `lock-sources-required.yml` | `pull_request` and `merge_group`; meant to be named by an organization ruleset (`.github/workflows/lock-sources-required.yml:4-10`, `:36-38`) |

`ci.yml` tests this repository itself. Local-path wrappers take a change at once, while external callers get it only when they bump their pin:

> `# Local reference (same-repo) -- consistent with dependency-review.yml,` (`.github/workflows/scorecard.yml:21`)

`security-lab-runner-lint.yml` and `security-codeql-weekly.yml` have no wrapper here. They are covered by unit tests only (`.github/workflows/ci.yml:156-188`).

The repository must stay public, or its callers break (`README.md:30-32`).

## Layers and where code is read from

Direction of dependency: caller workflow -> reusable workflow -> gate script or composite action -> policy or spec data. The Python scripts do not import each other. They are joined by subprocess calls, command-line arguments and the step environment.

| Logic | Data it reads | Reached by |
|---|---|---|
| `.github/scripts/run_lock_sources.py`, which runs `check_lock_sources.py` as a subprocess (`:268-275`) | `.github/lock-sources/policy.json` | both lock-source entry points |
| `.github/scripts/bind_aws_account.py` | `account_sha256` in the same policy file | each job that assumes an AWS role (`:4-11`) |
| `.github/actions/fleet-conformance-gate/validate_pyproject.py` | `fleet-conformance-spec.yml` | `conformance-gate` job |
| `.github/scripts/consumer_gate_candidate.py` | `CONSUMER_GATE_*` environment | embedded copies in `lint` and `test` |
| `scripts/lab_runner_form_lint.py` | the caller's workflows, plus an optional admitted-jobs file | embedded copy in `security-lab-runner-lint.yml` |

A called workflow does not bring this repository's files with it, so logic reaches the job in one of three ways. Know which one applies before editing:

1. **Canonical checkout.** The job checks out this repository at `inputs.autom8y_workflows_sha` (`.github/workflows/satellite-ci-reusable.yml:394`, `:1058`, `:3894`). Used for lock sources, the account pin and the conformance gate.
2. **Embedded copy.** The script is pasted into a heredoc, so it is pinned by the caller's `uses:` line. Edit the canonical file, then refresh the copy:
   - Consumer gate: two copies (`.github/workflows/satellite-ci-reusable.yml:586`, `:1504`), rewritten by `.github/scripts/embed_consumer_gate_candidate.py` (`--check` reports drift, `:8-9`).
   - Lab-runner lint: one copy (`.github/workflows/security-lab-runner-lint.yml:26`). A test asserts `embedded == canonical` (`tests/test_lab_runner_form_lint.py:67`).
   - Credential scan for retained uv caches: inline in five jobs (`.github/workflows/satellite-ci-reusable.yml:1276`, `:2424`, `:2854`, `:3229`, `:3607`).
3. **Caller-relative path.** `uses: ./.github/actions/validate-env-injection` (`.github/workflows/satellite-ci-reusable.yml:2040`, `:2800`, `:3136`, `:3592`) runs after the caller's checkout with no canonical checkout of the action. By GitHub's rule for `./` paths it should resolve in the caller's tree, so a caller that sets those env inputs needs its own copy. This is inferred from the path; no run was observed.

## Entry point: satellite-ci-reusable.yml

Callers must pass `mypy_targets`, `coverage_package` (`:46-53`) and `autom8y_workflows_sha` (`:309-312`), and must grant `id-token: write` (`:19-21`). Line numbers in this section refer to `.github/workflows/satellite-ci-reusable.yml`.

| Job | Runs when | Purpose |
|---|---|---|
| `lock-sources` (`:368`) | always | every `uv.lock` package comes from an expected host |
| `candidate-wheel` (`:421`) | dispatch on the default branch with a candidate run id (`:441`) | fetch an SDK wheel under test |
| `lint` (`:525`) | always | ruff, mypy, optional semgrep and config-spec validation |
| `matrix-prep` (`:1411`) -> `test` (`:1445`) | always | pytest, split into `test_splits` shards |
| `coverage-aggregate` (`:2559`) | sharded, with an aggregate threshold above 0 (`:2563`) | threshold on the merged coverage data |
| `integration` (`:2640`) | `run_integration` | tests marked `integration` |
| `convention-check` (`:2989`) | `convention_check` | checks spans emitted by instrumentation tests |
| `spectral-validation` (`:3364`), `spec-check` (`:3446`), `semantic-score` (`:3742`) | own opt-in inputs | OpenAPI lint, drift and score regression |
| `conformance-gate` (`:3837`) | on by default (`:183-186`) | caller's `pyproject.toml` against the fleet spec |
| `trivy-gate` (`:3933`) | pull requests only | CRITICAL vulnerabilities in the lockfile |

The graph is built so that failure never looks like a skip. Every other job needs `lock-sources`, runs under `!cancelled()`, and fails in its first step if that job did not succeed:

> `a skipped job can satisfy branch protection as skipped` (`:321`)

`test` applies the same idea to `lint`: shards start and then fail (`:1447-1449`, `:1934-1938`). A new job must follow this shape. `tests/test_check_lock_sources.py:1408-1427` lists every dependent job's exact `if:`, and `:1527-1533` compares that list with the real job graph.

## Key abstractions

- **Two pins that must match.** A caller pins this repository in `uses:` and again in `autom8y_workflows_sha`; "a satellite gets this job only after it bumps both its uses pin and that input" (`.github/workflows/satellite-ci-reusable.yml:356-357`, comment line break removed).
- **Signal versus gate.** The `lock-sources` job inside satellite CI is caller-controlled, because the caller supplies the SHA. The header says "NOT THE GATE (F-1)" (`.github/workflows/satellite-ci-reusable.yml:358`). The intended gate is the standalone workflow at a ruleset-pinned commit (`:360-361`). A test keeps the two jobs identical except for the canonical ref (`tests/test_check_lock_sources.py:1935`).
- **Policy row.** `policy.json` maps `owner/name` to extra allowed hosts. An unlisted repository gets CodeArtifact only, and a listed one must have a `uv.lock` (`.github/lock-sources/policy.json:2`). A name that nearly matches a listed one is refused, so a rename needs a policy change (`.github/scripts/run_lock_sources.py:50-69`).
- **Exit codes are contracts.** Lock check: 0 ok, 1 violation, 2 vacuous or usage error, 3 account mismatch (`.github/scripts/check_lock_sources.py:55-59`); the runner returns the worst code over all trees (`.github/scripts/run_lock_sources.py:42`). Conformance gate: 0, 1 fail, 2 parse error (`.github/actions/fleet-conformance-gate/validate_pyproject.py:7-10`).
- **Conformance dimension.** One validator per spec key, registered in `VALIDATORS` (`.github/actions/fleet-conformance-gate/validate_pyproject.py:236-243`). Exemptions in the spec can lower a threshold, turn a rule into WARN or skip the repository (`fleet-conformance-spec.yml:38-59`). A new dimension needs both a spec key and a validator.
- **Lab-runner rules R1, R3, R4, R5.** They limit how a job may be routed to a self-hosted runner and which credentials it may hold; the script docstring is the specification (`scripts/lab_runner_form_lint.py:4-157`).
- **Runner inputs.** `test_runs_on` moves only `test` and `coverage-aggregate`; `keyless_runs_on` moves only `matrix-prep` and `conformance-gate`; both apply on pull requests only (`.github/workflows/satellite-ci-reusable.yml:262-298`).

## Data flow

**Lock source check.** Checkouts of the caller at `github.sha` and at the pull request head, plus the canonical script and policy -> `run_lock_sources.py` -> one checker process per tree -> worst exit code. Repository and account arrive through the step's `env:`; the checker itself "reads NOTHING from the environment" (`.github/scripts/check_lock_sources.py:8`).

**AWS access.** `vars.AWS_ACCOUNT_ID` resolves to the caller's variables, so its hash is compared with the policy pin before any role is assumed (`.github/workflows/satellite-ci-reusable.yml:1050-1071`). Then OIDC role -> CodeArtifact token -> `UV_INDEX_*` variables -> `uv sync` (`:1073-1141`). By default `integration` assumes the deploy role and the other jobs the read role (`:23-26`); `package_fetch_role` replaces the role in four jobs, `test` not among them (`:116-119`).

**Consumer gate.** A publish run in another repository -> `candidate-wheel` fetches the wheel with an App token and re-uploads it -> `lint` and `test` install it over the locked version -> `UV_NO_SYNC=1` stops later `uv run` calls from reverting it (`:1205-1212`) -> the installed candidate is read again at the end (`:1260-1266`). The four candidate inputs are "passed together or not at all" (`:195`).

**Caller-supplied environment.** `KEY=VALUE` lines -> denylist check -> `GITHUB_ENV`. Protected prefixes are in `.github/actions/validate-env-injection/action.yml:24`.

**Pinned DuckDB extension.** These `test` steps run only if the caller has `scripts/ci_fetch_pinned_mysql_scanner.sh`; for other callers they are skipped (`.github/workflows/satellite-ci-reusable.yml:2065-2070`).

## Where the repository's own text misleads

- `README.md:40` says `lint` and `test` download the candidate from the other repository, and `README.md:55` names the `APP_ID` pair for it. The workflow now mints that token only in `candidate-wheel`, from the `CI_READ_APP_*` pair (`.github/workflows/satellite-ci-reusable.yml:494-503`).
- The usage examples in `README.md:13-24` and `.github/workflows/satellite-ci-reusable.yml:7-17` omit `autom8y_workflows_sha`, which is now `required: true` (`:311`). `CONTRIBUTING.md:55-62` shows only the `uses:` pin being bumped.
- The comment at `.github/workflows/satellite-ci-reusable.yml:3868-3869` says the conformance SHA is "parsed from github.workflow_ref"; the step uses the input (`:3894`).
- A green `ci.yml` does not mean the whole suite ran. From `tests/test_workflow_validation.py` it selects three consumer-gate classes (`.github/workflows/ci.yml:150-154`), so action pinning, permissions and template checks run only locally. `tests/test_validate_pyproject.py` and `tests/test_cache_credential_scan.py` are not run there either.
