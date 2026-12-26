---
domain: obs
generated_at: "2026-12-26T12:09:43Z"
expires_after: "7d"
source_scope:
  - "./src/**/*.py"
  - "./app/**/*.py"
  - "./pyproject.toml"
generator: theoros
source_hash: "gitidx-v1:c1300a0154b7e85f0baf437a79a629f30c7fcf30fd02d1cecf861f3fb5fd95b5"
source_commit: "e07b14e57fd38db6ca411815502231b77c4d464f"
evidence_hash: "gitidx-v1:65fe40559e187779c0d59bc809b42d52dd389588ffcb606216a482110857f91a"
anchor_source: "stamp-pin"
stamp: {pin_id: "f337b8683327690c", pin_commit: "e07b14e57fd38db6ca411815502231b77c4d464f", body_sha256: "0694cb78d91afd307cb677936acda889793198a264334489d9ff465c86593f44"}
confidence: 0.5
format_version: "1.0"
update_mode: "full"
incremental_cycle: 0
max_incremental_cycles: 3
---

# Observability

This repo ships reusable CI workflows, not a running service. It exports no runtime metrics, traces, logs or profiles, and it defines no SLOs, alert rules or dashboards. What it does have is a CI signal surface: annotations, job summaries, SARIF, artifacts and one coverage upload. It also has one opt-in job that validates spans emitted by a caller's tests.

## Instrumentation

- The repo's own package has no runtime dependencies: `dependencies = []` (`pyproject.toml:6`).
- The only OpenTelemetry import sits in a pytest plugin that the `convention-check` job writes at run time: "This plugin is written inline by the CI job and is not checked in." (`.github/workflows/satellite-ci-reusable.yml:3153`, import at `:3158`). Spans stay in memory and go to `spans.json`; nothing is sent to a backend (`.github/workflows/satellite-ci-reusable.yml:3173-3186`).
- The job is off by default (`.github/workflows/satellite-ci-reusable.yml:124-127`). The caller must supply the `convention-check` command and the `autom8y_telemetry` package (`:3159`, `:3212`).

What a green `convention-check` does not prove:

- The span-collecting pytest run ends in `|| true`, so failing instrumentation tests do not fail the job (`.github/workflows/satellite-ci-reusable.yml:3193-3199`).
- Zero spans is only a warning: "::warning::No spans collected." (`.github/workflows/satellite-ci-reusable.yml:3207`).
- Violations on span names without a dot are filtered out: "Filter out framework spans (no dots in name = not domain spans)" (`.github/workflows/satellite-ci-reusable.yml:3216`).

## Where each signal goes

| Signal | Sink | Behaviour to know |
|---|---|---|
| zizmor | Code scanning (public), artifact (private or internal), nothing (public fork PR) | Report-only by default (`.github/workflows/security-zizmor.yml:13`, `:92-99`). The local caller sets no threshold (`.github/workflows/zizmor.yml:21-23`), so findings here never fail it; a zizmor crash does (`.github/workflows/security-zizmor.yml:66-72`). Artifact kept 3 days (`:149`). |
| gitleaks | Log and summary; code scanning only if public | Upload failure is ignored (`.github/workflows/security-gitleaks.yml:234-235`). PR and merge-group ranges always enforce, whatever `history-scan` says (`:135-136`). |
| Scorecard | Code scanning | Upload failure is ignored (`.github/workflows/security-scorecard.yml:38-39`). Publishing is off here (`.github/workflows/scorecard.yml:25`). |
| TruffleHog | Log and summary | The summary text is fixed and does not state the outcome; read the job result (`.github/workflows/security-trufflehog.yml:31-39`). |
| Coverage | Codecov | Never blocks: `fail_ci_if_error: false` (`.github/workflows/satellite-ci-reusable.yml:2422`). The step has no `always()`, so it is skipped after a test failure (`:2418`). |
| Shard coverage | Artifact, 1 day | A missing file fails the shard, "not silently no-op into a lying-green gate" (`.github/workflows/satellite-ci-reusable.yml:2396-2399`). |
| Shard durations | Artifact, 14 days | Advisory; missing files only warn (`.github/workflows/satellite-ci-reusable.yml:2412-2415`). |
| Conformance | Annotations, summary, JSON on stdout | One row per dimension (`.github/actions/fleet-conformance-gate/validate_pyproject.py:281-316`). |

Two summaries can mislead:

- Integration: only the outcome `failure` takes the failure branch. Every other non-skipped outcome, including `cancelled`, writes "Integration Tests Passed" (`.github/workflows/satellite-ci-reusable.yml:2825`, `:2832`, `:2851`).
- Semantic score: the step runs under `set -euo pipefail` and sets its outputs only after the scorer succeeds. If the scorer exits non-zero, the `always()` summary has blank values and no BLOCKED line (`.github/workflows/satellite-ci-reusable.yml:3796-3812`, `:3815-3835`). The scorer lives in another repo, so its exit codes are not known here.

## Credentials for signal delivery

There is no telemetry push endpoint, so there is no telemetry credential and no credential-topology matrix to keep.

| Destination | Auth | Scope |
|---|---|---|
| Code scanning | Job token | `security-events: write` (`.github/workflows/security-zizmor.yml:27`, `.github/workflows/security-gitleaks.yml:41`, `.github/workflows/security-scorecard.yml:18`) |
| Codecov | None declared: the step passes only `files` and `fail_ci_if_error` (`.github/workflows/satellite-ci-reusable.yml:2419-2422`) | Whether uploads are accepted cannot be told from this repo, and a rejection would not turn the job red |

A caller of the scanning workflows must grant the same permission; the local callers do, for example "security-events: write" at `.github/workflows/zizmor.yml:19`.

## SLOs, alerts and runbooks

- No SLO, SLI, error budget, alert rule, paging integration or runbook exists in the tracked files. The nearest things to objectives are CI thresholds, such as the opt-in aggregate coverage gate: "Default-off (coverage_threshold_aggregate: 0)" (`.github/workflows/satellite-ci-reusable.yml:2562`).
- Two scans run on a timer, both at `cron: '0 6 * * 1'` (`.github/workflows/trufflehog-scan.yml:5`, `.github/workflows/scorecard.yml:5`). Neither has a notification step, so a failed run is visible only through the forge's own run status.
- The PR vulnerability gate does not watch main: "PR only: push and workflow_dispatch runs, including the sdk-publish" (`.github/workflows/satellite-ci-reusable.yml:3930`). A newly published CVE surfaces on the next PR.
- `templates/aegis-synthetic-coverage.yml.template` is not a synthetic monitor. It runs on push and PR, and its check is `uv run pytest tests/synthetic/ -q -s --tb=short` (`templates/aegis-synthetic-coverage.yml.template:18-22`, `:73`).
