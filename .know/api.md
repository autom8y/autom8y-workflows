---
domain: api
generated_at: "2026-12-26T12:09:39Z"
expires_after: "7d"
source_scope:
  - "./src/**/*.py"
  - "./app/**/*.py"
  - "./pyproject.toml"
generator: theoros
source_hash: "gitidx-v1:c1300a0154b7e85f0baf437a79a629f30c7fcf30fd02d1cecf861f3fb5fd95b5"
source_commit: "e07b14e57fd38db6ca411815502231b77c4d464f"
evidence_hash: "gitidx-v1:27572d8da6ece70e3842584168f34bffad3984fc291573a6ae9481d999b12209"
anchor_source: "stamp-pin"
stamp: {pin_id: "ae2d770b8abc283b", pin_commit: "e07b14e57fd38db6ca411815502231b77c4d464f", body_sha256: "877948fd5ec4a864e3bde93e4c81ff33e136ea13d42c45ffe67632bd89fb281c"}
confidence: 0.95
format_version: "1.0"
update_mode: "full"
incremental_cycle: 0
max_incremental_cycles: 3
---

# API Surface Knowledge

**Status**: No HTTP, gRPC, or WebSocket API surface detected.

This project does not expose a network API. If this assessment is incorrect, check for: route handler files, OpenAPI specs, proto definitions, or framework imports (FastAPI, Express, gin, Spring).

The repo holds GitHub Actions workflows and the scripts they run. Its only package manifest says so: "Test infrastructure for autom8y-workflows reusable GitHub Actions workflows" (`pyproject.toml:4`), with `dependencies = []` (`pyproject.toml:6`) and only `pytest` and `pyyaml` as test extras (`pyproject.toml:9-12`).

**False signal**: "OpenAPI" in `.github/workflows/satellite-ci-reusable.yml` refers to the calling repository's spec, not one here. The path is an input: "Path to the OpenAPI spec file" (`.github/workflows/satellite-ci-reusable.yml:150`).

## The interface callers do use

Other repositories call this one through `workflow_call`, so the `inputs:` blocks are the contract to protect. The largest is `.github/workflows/satellite-ci-reusable.yml:43-312`; the `security-*.yml` files beside it are the other callable workflows. Three points are easy to miss:

- **Three inputs are required**, not the two that the usage examples show: `mypy_targets` (`.github/workflows/satellite-ci-reusable.yml:46-49`), `coverage_package` (`.github/workflows/satellite-ci-reusable.yml:50-53`) and `autom8y_workflows_sha` (`.github/workflows/satellite-ci-reusable.yml:309-312`). The last must be the SHA that the caller's `uses` line pins: "not github.sha, which is the caller's own commit" (`.github/workflows/satellite-ci-reusable.yml:310`). The examples at `README.md:19-23` and `.github/workflows/satellite-ci-reusable.yml:13-17` omit it.
- **Retired inputs stay declared.** `governance_repo_root` is ignored but "Kept defined so that callers which still pass it do not fail." (`.github/workflows/satellite-ci-reusable.yml:302`).
- **The caller must grant OIDC.** Without the permissions block, jobs "fail with startup_failure (0 jobs created)" (`.github/workflows/satellite-ci-reusable.yml:21`).
