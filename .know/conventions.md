---
domain: conventions
generated_at: "2026-12-26T12:10:15Z"
expires_after: "7d"
source_scope:
  - "./src/**/*.py"
  - "./app/**/*.py"
  - "./pyproject.toml"
generator: theoros
source_hash: "gitidx-v1:c1300a0154b7e85f0baf437a79a629f30c7fcf30fd02d1cecf861f3fb5fd95b5"
source_commit: "e07b14e57fd38db6ca411815502231b77c4d464f"
evidence_hash: "gitidx-v1:caf42dc1db055e74f382f9331e1e0d5fe21468da8626ebc92826507cebe33d94"
anchor_source: "stamp-pin"
stamp: {pin_id: "ba548030fafc815a", pin_commit: "e07b14e57fd38db6ca411815502231b77c4d464f", body_sha256: "4650c909a8034f977edbefdfb28f6d903874377c6b7f564e36ce296cebbce697"}
confidence: 0.5
format_version: "1.0"
update_mode: "full"
incremental_cycle: 0
max_incremental_cycles: 3
---

# Conventions

The product is GitHub Actions YAML called by other repositories. The Python here is support code for those workflows and is not a package: `CONTRIBUTING.md:4` says "This is a workflows-only repo — not a library." Test conventions belong to the test-coverage domain.

## Error handling

**Fail closed, and say so.** A check that cannot run must not pass. Messages usually end in "refusing" or "failing closed": `"::error::the policy file is missing, or its account_sha256 is not lowercase hex of the right length; refusing"` (`.github/scripts/bind_aws_account.py:81`).

**Python**

- Each script defines one narrow exception for refusals: `class UsageError(Exception)` (`.github/scripts/check_lock_sources.py:101`), `CandidateError` (`.github/scripts/consumer_gate_candidate.py:102`), `PolicyError` (`.github/scripts/run_lock_sources.py:104`), `HarnessError` (`scripts/lab_runner_form_lint.py:256`).
- Low-level errors are converted at the point of reading. The three `.github/scripts` classes use `raise ... from None` (`.github/scripts/run_lock_sources.py:117`); the lint uses `from exc` and reports only the exception type (`scripts/lab_runner_form_lint.py:283`).
- Findings are collected and returned, not raised: helpers return a reason string or `None` (`.github/scripts/check_lock_sources.py:176`), or a list of problems (`.github/scripts/consumer_gate_candidate.py:154`). Exceptions mean the input could not be judged.
- `main(argv)` returns an int, and only the `__main__` block calls `sys.exit` (`.github/scripts/embed_consumer_gate_candidate.py:80`).
- The usual exit codes are 0 pass, 1 finding, 2 usage or harness error. The lock check adds 3 for an account mismatch, and also uses 2 for a vacuous pass where nothing relevant was checked (`.github/scripts/check_lock_sources.py:55`). Over several trees the highest code wins (`.github/scripts/run_lock_sources.py:281`).
- The account-handling scripts wrap `main` in a last-resort handler so no traceback prints a raw value (`.github/scripts/check_lock_sources.py:471`, `.github/scripts/run_lock_sources.py:290`, `.github/scripts/bind_aws_account.py:103`).

**Output is untrusted**

- Account-handling scripts print through `say` or `emit`, which mask any run of 12 or more digits as `<acct>` (`.github/scripts/run_lock_sources.py:108`, `.github/scripts/check_lock_sources.py:117`).
- Text taken from files is escaped before printing so it cannot become a runner command: `_command_text` (`.github/scripts/consumer_gate_candidate.py:356`) and `_plain` (`scripts/lab_runner_form_lint.py:286`).

**Workflow shell**

- Guards print `::error::` with the reason, then `exit 1`. Multi-command blocks normally open with `set -euo pipefail` (`.github/workflows/satellite-ci-reusable.yml:472`).
- In `satellite-ci-reusable.yml`, a dependent job must fail, not skip, when `lock-sources` fails, because "a skipped job can satisfy branch protection as skipped" (`.github/workflows/satellite-ci-reusable.yml:321`). Each one needs `lock-sources`, has `!cancelled()` in its `if:`, and starts with the step "Require lock-sources success" (`.github/workflows/satellite-ci-reusable.yml:525`). Tests enforce this (`tests/test_check_lock_sources.py:1527`, `tests/test_check_lock_sources.py:1558`).
- Do not soften a test step with `continue-on-error`; it was removed from the integration step because it hid non-zero pytest exits (`.github/workflows/satellite-ci-reusable.yml:2808`). The two remaining uses are both SARIF uploads (`.github/workflows/security-gitleaks.yml:235`, `.github/workflows/security-scorecard.yml:39`).
- Retry only known network flakes, with a bound and a final hard failure. The model is the three-attempt CodeArtifact token loop (`.github/workflows/satellite-ci-reusable.yml:1098`).

## File organization

| New thing | Where | Example |
|---|---|---|
| Reusable security scan | `.github/workflows/security-<tool>.yml`, `workflow_call` | `.github/workflows/security-zizmor.yml:4` |
| This repo's own run of that scan | a separate thin caller holding the triggers | `.github/workflows/gitleaks.yml:19` |
| Script a workflow fetches by sparse checkout | `.github/scripts/` | `.github/workflows/satellite-ci-reusable.yml:396` |
| Data shared by those scripts | `.github/lock-sources/policy.json` | `.github/scripts/run_lock_sources.py:88` |
| Fleet lint, embedded in its workflow | `scripts/` | `.github/workflows/security-lab-runner-lint.yml:26` |

Thin callers use a local reference: "never pin-stale again" (`.github/workflows/scorecard.yml:24`).

**Embedded copies.** Some Python is pasted into YAML as a quoted heredoc so the code that runs is the code the caller pinned. Edit the canonical file, then refresh the copy:

- `.github/scripts/consumer_gate_candidate.py` has two copies in `satellite-ci-reusable.yml`. Run `python3 .github/scripts/embed_consumer_gate_candidate.py`; `--check` reports drift (`.github/scripts/embed_consumer_gate_candidate.py:8`). Tested at `tests/test_workflow_validation.py:1017`.
- `scripts/lab_runner_form_lint.py` has one copy in `security-lab-runner-lint.yml`. The embed script does not cover it (`.github/scripts/embed_consumer_gate_candidate.py:21`). Tested at `tests/test_lab_runner_form_lint.py:57`.
- The lint must contain no literal GitHub expression opener, so it builds one: `_OPEN = "$" + "{{"` (`scripts/lab_runner_form_lint.py:193`).

**Twin job.** The `lock-sources` job and `lock-sources-required.yml` must stay identical except for the canonical ref (`tests/test_check_lock_sources.py:1935`). Change both together.

**Script layout.** The module docstring is the specification: usage, inputs, rules and exit codes (`.github/scripts/run_lock_sources.py:2`). Constants and compiled patterns follow the imports, then the exception class, helpers and `main`. The scripts under `.github/scripts/` import only the standard library, except a lazy pytest import in plugin code (`.github/scripts/consumer_gate_candidate.py:377`); the lint also needs PyYAML (`scripts/lab_runner_form_lint.py:174`).

## Workflow idioms

- **Pin by commit, with a version comment**: `actions/checkout@93cb6efe18208431cddfb8368fd83d5badbf9bfd # v5.0.1 (node24)` (`.github/workflows/ci.yml:21`). Callers pin this repository the same way (`CONTRIBUTING.md:39`).
- **Checkouts drop credentials** with `persist-credentials: false` (`.github/workflows/ci.yml:23`).
- **Pass values through `env:`** instead of interpolating them into `run:`: "The value is read through env, never interpolated into this script, and never echoed" (`.github/workflows/satellite-ci-reusable.yml:1042`). Older steps still interpolate, for example `uv sync --no-sources ${{ inputs.test_extras }}` (`.github/workflows/satellite-ci-reusable.yml:1141`). Do not copy that form.
- **Isolated Python**: fetched helpers run as `python3 -I` (`.github/workflows/satellite-ci-reusable.yml:419`).
- **Bind the account before assuming a role.** Caller variables are not trusted, so "Bind the AWS account to the pinned hash" comes before the credentials step (`.github/workflows/satellite-ci-reusable.yml:1066`); enforced by `tests/test_check_lock_sources.py:2167`.
- **New inputs default to today's behaviour**, and a retired input stays declared "so that callers which still pass it do not fail" (`.github/workflows/satellite-ci-reusable.yml:302`).
- **Comments carry the reason and the limits** of a control, including what it does not protect against (`.github/workflows/satellite-ci-reusable.yml:358`). Unproven platform claims are tagged `[UV-P: ...]` (`.github/workflows/lock-sources-required.yml:20`).

**Terms**

- *satellite*: a repository that calls these workflows (`README.md:9`).
- *canonical checkout*: this repository fetched at the SHA the caller passes as `autom8y_workflows_sha` (`.github/workflows/satellite-ci-reusable.yml:354`).
- *consumer gate*: a satellite run against an unreleased SDK wheel; its four inputs are "passed together or not at all" (`.github/workflows/satellite-ci-reusable.yml:195`).
- *hosted / owned*: whether a job can reach only GitHub-hosted runners; anything unproven is owned (`scripts/lab_runner_form_lint.py:86`).
- *listed*: a repository that is a key in `policy.json`; near-matches are refused (`.github/scripts/run_lock_sources.py:50`).

## Naming

- Reusable scans are named `"Security: <what>"`, as in `name: "Security: Gitleaks Secrets Scan"` (`.github/workflows/security-gitleaks.yml:1`).
- Workflow inputs are snake_case (`.github/workflows/satellite-ci-reusable.yml:46`); job ids are kebab-case (`.github/workflows/satellite-ci-reusable.yml:421`).
- Environment variables carry a feature prefix: `CONSUMER_GATE_*`, `LOCK_SOURCES_*`, `BIND_AWS_*` (`.github/scripts/consumer_gate_candidate.py:33`, `.github/scripts/run_lock_sources.py:85`, `.github/scripts/bind_aws_account.py:39`).
- Compiled patterns end in `_RE`. Exit codes are `EXIT_*` constants in the lock and account scripts (`.github/scripts/check_lock_sources.py:83`); the lint and consumer-gate scripts use bare integers.
- A heredoc marker is the script name in capitals plus `_PY`: `MARKER = "CONSUMER_GATE_CANDIDATE_PY"` (`.github/scripts/embed_consumer_gate_candidate.py:22`).
- Lint findings start with severity, rule and class, for example `RED R5 OWNED-KEYED` or `WARN R1 LAB-LABEL` (`scripts/lab_runner_form_lint.py:116`, `scripts/lab_runner_form_lint.py:20`).
- PR titles follow the conventional commit format (`CONTRIBUTING.md:48`).

## Documentation that lags the code

- `README.md:40` says "The `lint` and `test` jobs" fetch the candidate wheel, and `README.md:55` names `APP_ID` and `APP_PRIVATE_KEY`. The code uses one `candidate-wheel` job with a separate read-only App (`.github/workflows/satellite-ci-reusable.yml:422`, `.github/workflows/satellite-ci-reusable.yml:499`).
- The usage header shows `@main` (`.github/workflows/satellite-ci-reusable.yml:13`), and both it and the example at `README.md:19` omit `autom8y_workflows_sha`, which is `required: true` (`.github/workflows/satellite-ci-reusable.yml:311`).
