---
domain: test-coverage
generated_at: "2026-12-26T12:11:11Z"
expires_after: "7d"
source_scope:
  - "./src/**/*.py"
  - "./app/**/*.py"
  - "./pyproject.toml"
generator: theoros
source_hash: "gitidx-v1:c1300a0154b7e85f0baf437a79a629f30c7fcf30fd02d1cecf861f3fb5fd95b5"
source_commit: "e07b14e57fd38db6ca411815502231b77c4d464f"
evidence_hash: "gitidx-v1:d65b5ac3e6ba3eb0789cf55b97fc2c88563c6f511f6c4ddae86d7bb984abca75"
anchor_source: "stamp-pin"
stamp: {pin_id: "d81c646fd5ffd456", pin_commit: "e07b14e57fd38db6ca411815502231b77c4d464f", body_sha256: "11ed85b169c8f366e8757108afcffabaa7cbbc7415a2952c16cf129fc986c033"}
confidence: 0.5
format_version: "1.0"
update_mode: "full"
incremental_cycle: 0
max_incremental_cycles: 3
---

# Test Coverage

The product here is workflow YAML plus a few Python scripts. Tests either read the workflows statically or pull a step's `run:` body out of the YAML and execute it with bash against stubs. No test runs a workflow on a real runner.

## What CI runs, and what it does not

CI has no whole-suite run. Each job in `.github/workflows/ci.yml` names its test files, so **a new test file or class does not run in CI until you add it there**. Example: `-m pytest -q -p no:cacheprovider tests/test_lab_runner_form_lint.py` (`.github/workflows/ci.yml:171`).

Not run by any CI job:

- `tests/test_validate_pyproject.py`: the fleet-conformance validator's only unit tests.
- `tests/test_cache_credential_scan.py`.
- Most of `tests/test_workflow_validation.py`. CI selects only `TestConsumerGateCoverage`, `TestConsumerGateGuardScript` and `TestConsumerGatePytestStep` (`.github/workflows/ci.yml:150-154`). The generic checks therefore run only by hand: YAML validity, SHA pinning, input descriptions, checkout hardening, conditional jobs, env-injection wiring and templates (`tests/test_workflow_validation.py:158-767`). The actionlint and zizmor jobs (`.github/workflows/ci.yml:14-47`) are separate checks, not a run of these tests.
- `tests/test_consumer_gate_uv_offline.py`, which is deliberately opt-in: `reason="opt-in: set CONSUMER_GATE_UV_E2E=1 (needs uv and a warm uv cache; runs offline)"` (`tests/test_consumer_gate_uv_offline.py:34`).

No coverage measurement of this repo's own scripts is configured: the pytest config is only `testpaths = ["tests"]` (`pyproject.toml:15`). The coverage inputs and jobs in the satellite workflow measure callers' code.

## Running tests

Two runners are in use, and the choice matters:

| Suite | Command | Anchor |
|---|---|---|
| Lock sources, D1 vendor pin | `python3 -B -S -m unittest -v tests.test_check_lock_sources` (or `tests.test_d1_vendor_pin`) | `.github/workflows/ci.yml:112`, `.github/workflows/ci.yml:129` |
| Everything else | pytest with PyYAML; CI pins `pytest==8.4.2 pyyaml==6.0.2` | `.github/workflows/ci.yml:74` |

- The unittest suites must stay standard library only. `-S` "keeps site-packages out" (`.github/workflows/ci.yml:109`), and a test pins the lock-source CI command itself (`tests/test_check_lock_sources.py:2071-2082`).
- Because of `-S`, the check that the line-based workflow reader agrees with a real YAML parse always skips in that CI job: `self.skipTest("PyYAML not installed; the text extraction is used alone")` (`tests/test_check_lock_sources.py:1957`). Run that file under pytest with PyYAML after changing workflow layout.
- Scanner tests skip silently unless the exact pinned binary and `jq` are on PATH. Set `GITLEAKS_TESTS_REQUIRED=1` or `ZIZMOR_TESTS_REQUIRED=1` to turn the skip into a failure: `if os.environ.get("ZIZMOR_TESTS_REQUIRED") == "1":` (`tests/test_security_zizmor.py:93`; `tests/test_security_gitleaks.py:200`). A green local run without them proves little.

## Where coverage is strong

- **Lock-source gate**: by far the largest suite. It covers the checker, the runner, the policy file, AWS account binding, and the wiring of every dependent job: "Each refusal case is a single mutation of the clean lock" (split across `tests/test_check_lock_sources.py:12-13`).
- **Lab-runner form lint**: rule-by-rule accept and refuse tables, starting at `class TestRulesR1R3R4:` (`tests/test_lab_runner_form_lint.py:86`).
- **Secret and workflow scanners**: the real step bodies run against throwaway repos, with the old command kept as a control: "Control: the old step exits 0 on the same tree the new step fails." (`tests/test_security_zizmor.py:235`).
- **Consumer gate**: helper unit tests, the guard step run in bash, and mutation tests introduced by "each rule bites: a mutation of the real workflow must be reported" (`tests/test_workflow_validation.py:1037`).
- **D1 vendor pin**: the select, resolve, fetch and guard steps run in a sandbox with stub `aws` and `sha256sum` (`tests/test_d1_vendor_pin.py:176-237`).

## Gaps, highest risk first

1. **Env-injection denylist is never executed.** It guards caller-supplied env pairs in four jobs, `_ENV_INJECTION_JOBS = ["test", "integration", "convention-check", "spec-check"]` (`tests/test_workflow_validation.py:639`). The tests only look for text in the action, such as `assert "DENYLIST=" in content` (`tests/test_workflow_validation.py:654`), and CI does not run them. No test feeds it an allowed or a forbidden name.
2. **Generic workflow checks and the validator tests are outside CI** (first section). Adding them to `ci.yml` is the cheapest gain.
3. **Gate logic in satellite jobs is checked for wiring only.** Tests pin each job's `if`, `needs` and runner, for example `"trivy-gate": "${{ !cancelled() && (github.event_name == 'pull_request') }}"` (`tests/test_check_lock_sources.py:1426`), but not these step scripts:
   - shard list building (`.github/workflows/satellite-ci-reusable.yml:1435-1443`)
   - shard coverage combine and its empty-data refusal (`.github/workflows/satellite-ci-reusable.yml:2610-2623`)
   - semantic-score result parsing (`.github/workflows/satellite-ci-reusable.yml:3795-3812`)
   - Trivy ignore-file selection and staging (`.github/workflows/satellite-ci-reusable.yml:3989-4031`)
4. **The validator is tested through one function**: `from validate_pyproject import validate_project` (`tests/test_validate_pyproject.py:26`). The action wrapper and the real `fleet-conformance-spec.yml` are not exercised there.
5. **Count checks are loose floors.** `assert count >= 10` (`tests/test_workflow_validation.py:511`) still passes after several workflow files are deleted.

## Conventions for a new test

- **Test the shipped text.** Read the step from the workflow and run it; never paste a copy into the test. Match GitHub's shell: `["bash", "--noprofile", "--norc", "-e", "-c", script]` (`tests/test_security_gitleaks.py:261`).
- **Pair each refusal with a control.** Use a clean input that passes, the legacy command, or a mutation of the real workflow (`tests/test_workflow_validation.py:1039-1052`).
- **Isolate the environment.** Build `env` by hand or strip inherited variables, put stubs first on PATH, and use `tmp_path` (pytest) or `tempfile.TemporaryDirectory` (unittest). See `tests/test_d1_vendor_pin.py:198-220` and `tests/test_consumer_gate_candidate.py:385-392`.
- **Generate sensitive-looking values at runtime.** "no 12-digit literal appears in this file" (`tests/test_check_lock_sources.py:9`); the lock-source harness also asserts that no 12-digit run reaches the output (`tests/test_check_lock_sources.py:221-225`). Gitleaks fixtures build fake keys the same way (`tests/test_security_gitleaks.py:94-117`).
- **Fixtures are inline.** Strings, dicts and small builders live in the test file. The only shared helper module is `tests/_consumer_gate_support.py`, which builds dummy wheels "with the standard library's zipfile" (`tests/_consumer_gate_support.py:3`).
- **The YAML key `on` loads as `True`.** Use `doc.get("on", doc.get(True))` (`tests/test_security_codeql_weekly.py:48`).
- **Naming.** Pytest files use `Test*` classes or plain `test_*` functions with `parametrize`; unittest files use classes without the `Test` prefix and `subTest`, e.g. `class Runner(_RunnerCase):` (`tests/test_check_lock_sources.py:1124`).

## Edits that need a matching edit

- **Embedded scripts must equal their canonical file.** The lab-runner lint is compared with `assert embedded == canonical` (`tests/test_lab_runner_form_lint.py:67`). The consumer-gate helper appears twice in the satellite workflow; after editing it run `python3 .github/scripts/embed_consumer_gate_candidate.py` (`tests/test_workflow_validation.py:1021-1025`).
- **Scanner versions are pinned in both the workflow and `ci.yml`**: "the tests fail on a mismatch" (`.github/workflows/ci.yml:60`, `.github/workflows/ci.yml:88`).
- **Adding or renaming a satellite job** means updating the expected job table: `self.assertEqual(sorted(names[1:]), sorted(EXPECTED_DEPENDENT_IFS))` (`tests/test_check_lock_sources.py:1530`).
