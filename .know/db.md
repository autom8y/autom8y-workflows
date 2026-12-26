---
domain: db
generated_at: "2026-12-26T12:09:17Z"
expires_after: "7d"
source_scope:
  - "./src/**/*.py"
  - "./app/**/*.py"
  - "./pyproject.toml"
generator: theoros
source_hash: "gitidx-v1:c1300a0154b7e85f0baf437a79a629f30c7fcf30fd02d1cecf861f3fb5fd95b5"
source_commit: "e07b14e57fd38db6ca411815502231b77c4d464f"
evidence_hash: "gitidx-v1:7c77a726222c53c2b14458d1f70398cab72366f3d89708c2c71f718fd899fa47"
anchor_source: "stamp-pin"
stamp: {pin_id: "f67e3dd95057c5eb", pin_commit: "e07b14e57fd38db6ca411815502231b77c4d464f", body_sha256: "880958919a4d7cae65625817bb5038f9af5d9ffe37306a125aa8bae79c50fd67"}
confidence: 0.95
format_version: "1.0"
update_mode: "full"
incremental_cycle: 0
max_incremental_cycles: 3
---

# Database Schema Knowledge

**Status**: No database layer detected.

This project does not manage a relational schema. If incorrect, check for:
ORM model files, migration directories, or driver dependencies.

The Python project exists only to test the reusable workflows: `description = "Test infrastructure for autom8y-workflows reusable GitHub Actions workflows"` (`pyproject.toml:4`). It declares `dependencies = []` (`pyproject.toml:6`), and its test extra is only pytest and pyyaml (`pyproject.toml:9-12`).

## The one false lead: DuckDB and mysql_scanner in CI

A search for database names hits `.github/workflows/satellite-ci-reusable.yml:2045-2214` and `tests/test_d1_vendor_pin.py`. Those steps install a pinned DuckDB extension on the runner for a calling repo's tests. They define no schema and run no query here.

- **Who it serves**: each step runs only if the calling repo has `scripts/ci_fetch_pinned_mysql_scanner.sh`. The workflow comment says "autom8y-data ships that script (autom8y-data #100); no other satellite does" (`.github/workflows/satellite-ci-reusable.yml:2066-2067`, joined across the line break).
- **Why it fails the job instead of skipping**: "Fail-closed posture is LOAD-BEARING" (`.github/workflows/satellite-ci-reusable.yml:2072`). A silent skip would fall back to the unpinned extension resolver and reopen a crash (`.github/workflows/satellite-ci-reusable.yml:2072-2074`).
- **Where to look for schema facts**: not in this repo. The workflow comments attribute the pin decision to the calling repo, "autom8y-data ADR-D1" (`.github/workflows/satellite-ci-reusable.yml:2050`).
