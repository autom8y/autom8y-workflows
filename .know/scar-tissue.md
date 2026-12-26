---
domain: scar-tissue
generated_at: "2026-12-26T12:12:02Z"
expires_after: "7d"
source_scope:
  - "./src/**/*.py"
  - "./app/**/*.py"
  - "./pyproject.toml"
generator: theoros
source_hash: "gitidx-v1:c1300a0154b7e85f0baf437a79a629f30c7fcf30fd02d1cecf861f3fb5fd95b5"
source_commit: "e07b14e57fd38db6ca411815502231b77c4d464f"
evidence_hash: "gitidx-v1:119581fb643932ed4f319fcda9eea267b8ec21a67b646aeeafb11e9981e7d3bc"
anchor_source: "stamp-pin"
stamp: {pin_id: "aeadf893b14746d1", pin_commit: "e07b14e57fd38db6ca411815502231b77c4d464f", body_sha256: "78782bf83a82c16bbe495896dd0c4dc26b7090a9c2311c1afccee50b05d350d8"}
confidence: 0.5
format_version: "1.0"
update_mode: "full"
incremental_cycle: 0
max_incremental_cycles: 3
---

# Scar Tissue

Failure accounts come from commit messages and code comments. CI run ids, HTTP status codes and fleet-wide breakages were not checked against the forge, and no tests were run for this catalog. "None found" means a pattern search of some test files and a test-name listing of others, not a reading of every test.

## SCAR-001: uv followed editable path sources that do not exist in CI

Category: integration failure. Satellites declare editable local paths in `[tool.uv.sources]`; in CI those paths are absent and `uv sync` failed with "Distribution not found". Three attempts were needed: `--no-sources` on `uv sync` only (5718454), then a job-level `UV_NO_SOURCES=1` (a719b0f), which uv does not recognize, then the explicit flag on every command (8b5ba88). The dead variable was removed in d1ca0a1.

Fix location: `.github/workflows/satellite-ci-reusable.yml`, every `uv sync`, `uv run`, `uv export` and `uv pip install` (for example lines 1141, 1201, 1204, 1215, 2217, 2365, 2806, 3142, 3598).

Defensive pattern: `--no-sources` is passed on each command, never through the environment. Regression test: none found that requires the flag on every uv command; `_ALLOWED_UV_RUN_FLAGS` in `tests/test_workflow_validation.py:806` allows it but does not demand it.

Relevant to: anyone adding a uv step to the reusable workflow, because a step without the flag passes review here and breaks only in satellites.

Evidence: commits 5718454, a719b0f, 8b5ba88, d1ca0a1 (bodies).

## SCAR-002: permissions placed or inherited wrongly broke checkouts and SARIF uploads

Category: config drift. Two forms of the same mistake. (a) `contents: read` sat under `env:` instead of `permissions:` in the integration job, so checkout failed with "Repository not found" on all satellites (20c9007). (b) Callers of the reusable scans lacked `security-events: write`, so the SARIF upload failed; the callee's own block did not help. This was fixed one caller at a time: `zizmor.yml` (d612c32), the missed second caller in `ci.yml` (e58d15a), then `gitleaks.yml` (406b325).

Fix location: `.github/workflows/satellite-ci-reusable.yml:2646-2648`; `.github/workflows/zizmor.yml:17-19`; `.github/workflows/ci.yml:37-39`; `.github/workflows/gitleaks.yml:9-11`.

Defensive pattern: explicit permissions per job. Regression test: `test_jobs_with_steps_declare_permissions` (`tests/test_workflow_validation.py:415`) and `test_conditional_job_has_permissions` (line 574). Gap: no test found that a caller of a SARIF-uploading reusable grants `security-events: write`.

Relevant to: security-workflow and CI authors; when a caller is fixed, search for every other caller of the same reusable.

Evidence: commits 20c9007, d612c32, e58d15a, 406b325.

## SCAR-003: caller-supplied environment text was written to the job environment unchecked

Category: security. `test_env` and `convention_check_test_env` were echoed straight into the job environment file, so a caller could override protected names. 5636048 added a line-by-line KEY=VALUE check and a denylist (GITHUB_*, ACTIONS_*, RUNNER_*, AWS_*, UV_INDEX_*, PATH, HOME, SHELL). The guard was then copied four times and later extracted to one composite action (2ea6ff5).

Fix location: `.github/actions/validate-env-injection/action.yml`, called from `.github/workflows/satellite-ci-reusable.yml:2040,2800,3136,3592`.

Regression tests: `TestEnvInjectionCompositeAction` (`tests/test_workflow_validation.py:642-659`) and `test_env_injection_uses_composite_action` (line 613).

Relevant to: anyone adding a free-text input that reaches the environment; use the composite action, do not write a fifth copy.

Evidence: commits 5636048, 2ea6ff5. The composite action's body was not read (UNVERIFIED).

## SCAR-004: an unauthenticated fetch saved an error page as the fleet ruleset

Category: integration failure. The Spectral ruleset was fetched with curl from a private repository; the 404 page was saved as `spectral-fleet.yaml`. The commit records that no satellite had ever validated against the real ruleset until then (89f0423). The gate also went from non-blocking (619f075) to blocking (dc25ea4).

Fix location: `.github/workflows/satellite-ci-reusable.yml:3391-3412`, an App token plus an authenticated sparse checkout; the token is now the read-only one narrowed to one repository (3346cd2).

Defensive pattern: private cross-repository content comes through an authenticated checkout, which fails the step when it cannot read. Regression test: none found for the fetch.

Relevant to: anyone adding a cross-repository read; the caller's own job token cannot read another private repository.

Evidence: commits 89f0423, 619f075, dc25ea4, 3346cd2.

## SCAR-005: sparse-checkout lists silently omitted files the job needed

Category: integration failure. Two failures in a row in the Spectral job. First, `spectral-functions/` was missing from the list, so a custom rule function was unavailable and the job failed fleet-wide (1897911). The fix carried an inline comment on the path line; sparse-checkout read the comment as part of the path, excluded the directory without an error, and broke every satellite again (121419e). The semantic-score job had a related run of wrong targets: a repository that does not exist (e3480a3), then a wrong path (701a6ac), then the restored `tools/` prefix (4710f62).

Fix location: `.github/workflows/satellite-ci-reusable.yml:3408-3411` and `:3785`.

Defensive pattern: path lines carry no trailing comment; comments go on their own YAML lines outside the block. Regression test: none found for the Spectral or semantic-score lists; the lock-sources list is pinned at `tests/test_check_lock_sources.py:1899,1968`.

Relevant to: anyone editing a `sparse-checkout: |` block.

Evidence: commits 1897911, 121419e, e3480a3, 701a6ac, 4710f62.

## SCAR-006: floating transitive dependency broke every satellite's spec lint

Category: config drift. `spectral-cli` was version-pinned (dc47ab7) but its transitives floated. `@stoplight/spectral-rulesets` 1.22.3 crashed with exit 2 on OpenAPI 3.1 specs, which broke satellite deploys fleet-wide around 2026-05-21 with no code change (cbc3c58).

Fix location: `.github/workflows/satellite-ci-reusable.yml:3414-3436`, a generated `package.json` with `overrides` holding rulesets at 1.22.2, installed locally.

Defensive pattern: pin the transitive, not only the top package. The comment says to move the pin when a fixed release ships. Regression test: none found.

Relevant to: dependency-update work; removing the override reopens the crash.

Evidence: commits dc47ab7, cbc3c58.

## SCAR-007: the conformance gate ran satellites' stale copies, then resolved the wrong commit twice

Category: config drift. A `./.github/actions/...` reference in a reusable workflow resolves in the caller's checkout, so the fleet conformance gate ran each satellite's vendored copy and could pass falsely (f2fc0a9). The first repair used `github.action_ref`, which gave the checkout action's own ref, so the canonical checkout failed (run 24866314031). The second parsed `github.workflow_ref` (0350743), which failed on pull requests (run 24866822272). The lasting fix is a required explicit input (c88caab).

Fix location: `.github/workflows/satellite-ci-reusable.yml:309-312` (`autom8y_workflows_sha`) and `:3890-3902`. The comment at lines 3868-3889 still describes the retired `workflow_ref` parsing; line 3894 is what runs.

Defensive pattern: canonical content is checked out at a SHA the caller passes literally. The same input is reused by the lock-sources and account-binding checkouts. Regression tests: `test_workflows_sha_input_says_literal_sha` (`tests/test_check_lock_sources.py:1948`) and `test_checkout_refs_and_sparse_paths` (line 1899), for the lock-sources use. No dedicated test was found for the conformance-gate checkout.

Relevant to: reusable-workflow authors; do not derive the pin from GitHub context values, and move the `uses:` pin and the input together.

Evidence: commits f2fc0a9, 0350743, c88caab.

## SCAR-008: requires-python ceilings (SCAR-PYPROJ-001) need a named exemption

Category: config drift. The conformance validator rejects an upper bound on `requires-python`. Five satellites legitimately carry one, so 0fb7b75 added an exemption keyed to a decision record; it suppresses only that rule, warns, and leaves the minimum-version check active. SCAR-PYPROJ-001 is defined outside this repository; only citations of it are here.

Fix location: `.github/actions/fleet-conformance-gate/validate_pyproject.py` (`validate_project`) and `fleet-conformance-spec.yml:44,66-87`.

Regression tests: `tests/test_validate_pyproject.py:43-133`, including `test_floor_violation_fails_even_with_exemption` (line 83) and `test_adr_exemption_wrong_field_does_not_suppress` (line 122).

Relevant to: anyone editing the conformance spec; add an exemption per repository rather than loosening the rule.

Evidence: commit 0fb7b75. The validator's body was not read (UNVERIFIED).

## SCAR-009: consumer gate failed falsely because the candidate install loosened other packages

Category: integration failure. Force-installing a candidate SDK re-resolved related packages: the OpenTelemetry SDK moved ahead of its API and span-emitting tests failed with an AttributeError, so the gate failed on two telemetry publishes (646b8f8). Constraining the install then needed three corrections: export all extras and stop hiding export errors in the lint job (09a13ea), exclude workspace members, which uv rejects as constraints (20e55f4), and carry `--all-extras` to the test job (c824da5). The missing extras had caused a shard hang on 2026-06-10.

Fix location: `.github/workflows/satellite-ci-reusable.yml:1162-1204` (lint) and `:2245-2266` (test). The two blocks are parallel copies.

Defensive pattern: constraints exported from the lock with `--no-emit-workspace --all-extras`, minus the candidate itself; export errors stay visible. Regression test: none found that pins those export flags.

Relevant to: consumer-gate work; change both copies together, since 09a13ea was followed by c824da5 for the other job.

Evidence: commits 646b8f8, 09a13ea, 20e55f4, c824da5.

## SCAR-010: consumer gate could test the locked SDK and still pass (S-126)

Category: integration failure (false green). A plain `uv run` re-synced the environment to `uv.lock` after the candidate was installed, so lint and tests could run against the locked version and pass. Fixed in 05a19be.

Fix location: `.github/workflows/satellite-ci-reusable.yml:1205-1212` (`UV_NO_SYNC=1` after install), `:1255-1266` and `:2370-2379` (re-read after the last `uv run`), `:2343-2368` (pytest plugin loaded on the command line); the check itself is `.github/scripts/consumer_gate_candidate.py`, embedded in the workflow.

Defensive pattern: prove the candidate is installed, in-process and after the fact, instead of assuming it. Regression tests: `TestConsumerGateCoverage` (`tests/test_workflow_validation.py:1006-1294`), `test_p0_r2_plain_uv_run_resyncs_and_the_plugin_refuses` (`tests/test_consumer_gate_uv_offline.py:268`), and `tests/test_consumer_gate_candidate.py`.

Relevant to: anyone adding a step after the candidate install; any new `uv run`, `uv sync` or environment override there is checked by these tests. The embedded script must match its canonical file (`test_embedded_helper_matches_the_canonical_file`, line 1017).

Evidence: commit 05a19be; `CHANGELOG.md:109-119`.

## SCAR-011: the aggregate coverage gate did not work for sharded callers

Category: integration failure. The gate added in ee5b0d1 had several stacked faults. A missing `pytest_disable_coverage` clause made the aggregate job run with no data (fd333f1). Then 8685fc8 fixed four more: dotfiles were excluded from the upload, same-named files collided on a merged download, the job had no source checkout, and an `--include` pattern matched nothing. The broken gate also blocked the satellite deploy gate.

Fix location: `.github/workflows/satellite-ci-reusable.yml:2385-2399` (upload, `include-hidden-files`, `if-no-files-found: error`) and `:2559-2638` (condition, checkout at `github.sha`, per-shard folders, `coverage>=7,<8`, empty-data check).

Defensive pattern: missing or empty shard data fails the job. The recorded paths are absolute, so this job must follow the test job's runner (b91876b, lines 2565-2566). Regression test: the condition and the runner expression are pinned in `tests/test_check_lock_sources.py:1537,1633`; no test found for the hidden-file, merge or empty-data parts.

Relevant to: coverage and runner-routing work; keep the upload condition and the job condition in step.

Evidence: commits ee5b0d1, fd333f1, 8685fc8, b91876b; `tests/test_check_lock_sources.py:1656`.

## SCAR-012: the CodeArtifact token fetch killed jobs on a connect timeout

Category: integration failure (transient). A single `get-authorization-token` call with no retry exited 255 on a connect timeout and ended the job before any check ran. 93dbbc2 wrapped all five call sites in three attempts with explicit connect and read timeouts.

Fix location: `.github/workflows/satellite-ci-reusable.yml`, the token loops starting at lines 1113, 2012, 2771, 3107 and 3563.

Defensive pattern: retry the transient case, then fail hard on an empty token, so a real outage still blocks. Regression test: none found.

Relevant to: anyone adding a CodeArtifact step or editing one loop; the five copies must stay alike.

Evidence: commit 93dbbc2; `.github/workflows/satellite-ci-reusable.yml:1098-1131`.

## SCAR-013: an unpinned DuckDB extension could return a crash already fixed downstream

Category: integration failure. autom8y-data had pinned `mysql_scanner` to remove a SIGSEGV; CI could still fall back to the unpinned repository resolver and hide or reopen it. 9c0f9ca made CI fetch the same pinned file; 008fb31 chose the pin by runner platform; ea5f06b kept the fetch script's pin and the guard's pin independent.

Fix location: `.github/workflows/satellite-ci-reusable.yml:2045-2214`. Every step runs only when the caller has `scripts/ci_fetch_pinned_mysql_scanner.sh`.

Defensive pattern: fail closed on an unknown platform, empty URL, absent file or sha256 mismatch, on cache hit and miss alike; no `restore-keys`. Regression tests: `tests/test_d1_vendor_pin.py`, including `test_cache_key_template_and_no_restore_keys` (line 366) and `test_no_sha_is_handed_to_the_script` (line 547).

Relevant to: cache, runner-platform and DuckDB version changes; adding a prefix restore or a third platform without a pin breaks the guarantee.

Evidence: commits 9c0f9ca, 008fb31, ea5f06b; `tests/test_d1_vendor_pin.py:352,423,461`.

## SCAR-014: the secrets scan was always green

Category: security (false green). The shared gitleaks step ended in `|| true`, so the check passed whatever it found (6753f94). Findings were also printed unredacted until b210b5b and 9a8f7ac.

Fix location: `.github/workflows/security-gitleaks.yml:100-207`.

Defensive pattern: the scanner's exit code is the step's exit code; `--redact` on every scan, no `--verbose`, and the binary's sha256 is checked before extraction (line 70). Regression tests in `tests/test_security_gitleaks.py`: `test_scan_failure_is_not_swallowed` (379), `test_every_gitleaks_invocation_redacts` (344), `test_install_verifies_the_download` (426).

Relevant to: security-workflow authors; callers get a fix only when they bump their pin.

Evidence: commits 6753f94, b210b5b, 9a8f7ac; `tests/test_security_gitleaks.py:356`.

## SCAR-015: once enforcing, the secrets scan reported old findings on every pull request

Category: security. A full-history scan failed every pull request for findings already in the base history. c135ab2 scans only the change's commits on `pull_request` and `merge_group`. An earlier form of that change also excluded the event's base commit; a review found this could hide commits that will land when the base commit is off the base branch, so only the base branch is excluded.

Fix location: `.github/workflows/security-gitleaks.yml:134-173`.

Defensive pattern: a missing head commit or a range with no lower bound fails the job; the base sha is a fallback only. Regression tests: `test_base_commit_off_the_base_branch_hides_nothing` (`tests/test_security_gitleaks.py:1029`), `test_head_missing_from_the_checkout_fails` (1008), `test_no_base_at_all_fails` (1059).

Relevant to: anyone simplifying the range logic; adding the base sha back as a second exclusion can only cause misses.

Evidence: commit c135ab2 (body, including the compliance-read section); `.github/workflows/security-gitleaks.yml:73-87`.

## SCAR-016: the zizmor scan passed whatever it found or skipped

Category: security (false green). The shared zizmor step reported findings without failing, and inputs it could not parse were skipped with only a warning. 79895fe added a severity threshold, counts and output checks. The threshold default is `none`, so a caller that sets nothing still gets a report only.

Fix location: `.github/workflows/security-zizmor.yml:36-132`.

Defensive pattern: the exit code must match the counted findings, empty output is an error, and skipped inputs fail any threshold (lines 57-59, 71-88, 102-108). Regression tests: `test_legacy_step_never_failed` (`tests/test_security_zizmor.py:234`), `test_masked_exit_code_is_red` (276), `test_empty_output_is_red` (331), `test_skipped_inputs_fail_a_threshold` (385).

Relevant to: security-workflow authors; the SARIF form exits 0 on findings, so it cannot be the gate.

Evidence: commit 79895fe; `tests/test_security_zizmor.py:183`.

## SCAR-017: failed integration tests left the job green

Category: integration failure (false green). `continue-on-error: true` hid every non-zero pytest exit, including exit 4, where no test runs. 0eac538 added a visible banner but kept the job green; a32ca38 made any non-zero exit fail it.

Fix location: `.github/workflows/satellite-ci-reusable.yml:2808-2852`.

Defensive pattern: the wrapper records the code for the report and then exits with it. Regression test: none found for this step.

Relevant to: anyone tempted to quiet a flaky integration suite; do not restore `continue-on-error`.

Evidence: commits 0eac538, a32ca38.

## SCAR-018: jobs running caller code held an App token

Category: security. Lint and test run the calling repository's code and also minted a GitHub App token. 9d9a5d4 moved the only need for it, the candidate wheel download, to a separate job that checks out nothing, and retired the governance checkout. Later changes moved read jobs to a read-only App (3346cd2), narrowed semantic-score (47110ff), and removed the login from integration (5ca74cd). That last step reverses 70d7481, which had added the App login after checkouts failed; the cause fixed in 20c9007 was a misplaced permission.

Fix location: `.github/workflows/satellite-ci-reusable.yml:421-523` (`candidate-wheel`), `:1944-1954` (retired `governance_repo_root`), `:2661-2667` (integration checkout).

Defensive pattern: a job holds a token or runs caller code, not both, for the test job and every input-selectable job. Regression test: `test_only_the_test_and_keyless_jobs_take_their_runner_from_inputs` (`tests/test_check_lock_sources.py:1633`), which pins the set of jobs naming the App pair.

Relevant to: anyone adding a cross-repository read to lint or test; fetch in a separate job and pass an artifact.

Evidence: commits 70d7481, 20c9007, 9d9a5d4, 3346cd2, 47110ff, 5ca74cd; `tests/test_check_lock_sources.py:1633-1711`.

## SCAR-019: caller-chosen runners had to be limited to pull requests

Category: security. `test_runs_on` (5cbf368) grew a JSON list form (1a226f0), then an empty-list guard (557e847), and `keyless_runs_on` followed (ff4a740). The inputs applied on every event. 32e8394 closed this: they apply on `pull_request` only, and the list form was dropped.

Fix location: `.github/workflows/satellite-ci-reusable.yml:1415,1451,2566,3841`; the rule is written at lines 262-300.

Defensive pattern: every other event uses a hosted runner. Regression tests: `test_selectable_runs_on_pr_only_and_single_label` (`tests/test_check_lock_sources.py:1713`) and the pinned expressions at line 1633.

Relevant to: runner-routing work; `test` and `coverage-aggregate` must keep the same runner class (see SCAR-011).

Evidence: commits 5cbf368, 1a226f0, 557e847, ff4a740, 32e8394.

## SCAR-020: a caller's variable could redirect role assumption to another account

Category: security. The account id was first hardcoded, then moved to `vars.AWS_ACCOUNT_ID` (224e30d). A repository variable outranks the organization's, so anyone able to write a caller's variables could send the job's identity token to another account. faa7bea binds the value to a pinned hash before any role is assumed. The commit describes an exposure, not a known misuse.

Fix location: `.github/scripts/bind_aws_account.py` (`main`, line 75), run at `.github/workflows/satellite-ci-reusable.yml:1070,1992,2719,3064,3520`; the pin is `account_sha256` in `.github/lock-sources/policy.json`.

Defensive pattern: empty or different values fail before the credentials step; the hash is never copied into a workflow. Regression tests: `AwsAccountBinding` (`tests/test_check_lock_sources.py:2122-2190`), notably `test_every_role_assumption_is_bound` (2167), and `test_no_policy_is_inlined_in_either_workflow` (879). Gap: `templates/aegis-synthetic-coverage.yml.template:50` assumes a role from the same variable, and no reference to the binding script was seen in it.

Relevant to: anyone adding a role assumption.

Evidence: commits 224e30d, faa7bea.

## SCAR-021: automatic pin propagation failed on every recent run and was retired

Category: integration failure. `propagate-reusable-pin.yml` (07c26ad) failed on all of its last 10 runs with HTTP 403 at the first satellite. The likely cause given is a missing workflows permission on the App; making it work meant widening that App. 6f781db deleted it.

Fix location: `.github/workflows/propagate-reusable-pin.yml` no longer exists, on purpose. Pins move by a reviewed pull request in each satellite.

Defensive pattern: none in code; this is a decision. Regression test: not applicable.

Relevant to: release and fleet work; a fix here reaches no externally pinned caller until its pin is bumped, and the auto-bumper should not be rebuilt without revisiting the permission question.

Evidence: commits 07c26ad, 6f781db (body); file absent from the tracked file list at e07b14e.

## SCAR-022: the convention check failed on framework spans

Category: integration failure (false red). The check failed on spans the framework emits. The first filter dropped the `UNKNOWN_ATTRIBUTE` type (9ab5eb7); it was replaced soon after by a filter on span names, where a name without a dot is not a domain span (094fa67).

Fix location: `.github/workflows/satellite-ci-reusable.yml:3210-3227`.

Defensive pattern: only dotted span names count. A domain span named without a dot is therefore not checked. Zero collected spans gives only a warning (lines 3206-3208). Regression test: none found.

Relevant to: observability and span-naming work.

Evidence: commits 9ab5eb7, 094fa67 (diffs).

## SCAR-023: the lab-runner lint had bypasses that later commits closed

Category: security. The lint added in 0a6bd94 read only jobs naming the lab variable, so 8af9fab added R5, which reads every job. The admitted-jobs list (e8a1a39) was then tightened twice: rows bind to the exact runner and call, repeated and merge YAML keys are refused, and inherited id-tokens count (1fcc6b8); rows bind to every input and matrix jobs are refused (73caf44). The short route form, where the variable's value was itself the label, was retired in dbe1b7b.

Fix location: `scripts/lab_runner_form_lint.py`: `_StrictLoader` (260), `_inherits_oidc` (796), `_owned_key_classes` (824), `_row_fault` (875), `load_admitted` (901), `_has_matrix` (929), `lint_admitted` (934).

Defensive pattern: anything not provably hosted is treated as owned, and malformed input is an error. Regression tests in `tests/test_lab_runner_form_lint.py`: `test_embedded_script_matches_canonical_file` (57), `test_every_route_not_provably_hosted_is_owned` (813), `test_row_that_no_longer_matches_reads_red` (1157), `test_the_short_plain_form_is_retired_and_red` (1382).

Relevant to: runner-routing and lint work; the script has an embedded copy in `.github/workflows/security-lab-runner-lint.yml` that must be rebuilt with it.

Evidence: commits 0a6bd94, 8af9fab, e8a1a39, 1fcc6b8, 73caf44, dbe1b7b; `CHANGELOG.md:11-56`.

## SCAR-024: worker and time limits had to become inputs

Category: performance cliff. `-n auto` starts one worker per CPU, which can exceed runner memory on heavy suites, so 33096f8 added an optional cap. The fixed 20-minute test timeout was too short for one large suite, so 006dc3f made it an input.

Fix location: `.github/workflows/satellite-ci-reusable.yml:92` (`test_maxprocesses`), `:250-253` (`test_timeout`), `:2296-2306`.

Defensive pattern: opt-in limits with unchanged defaults. Regression test: none found for the cap.

Relevant to: test-infrastructure work on memory or timeout failures in satellites.

Evidence: commits 33096f8, 006dc3f.

## SCAR-025: scratch files reached a commit elsewhere in the fleet

Category: security. A scratch file under `tmp/` was committed in another satellite because nothing ignored the folder; the commit here calls the class scratch-file credential commits. 6681788 added the ignore rule to this repository as prevention.

Fix location: `.gitignore:81`.

Defensive pattern: `tmp/` is ignored. Regression test: none found. No such commit in this repository was seen in the commit subjects.

Relevant to: platform-wide; keep scratch work under ignored folders.

Evidence: commit 6681788 (body).

## Category coverage and gaps

Security: SCAR-003, 014, 015, 016, 018, 019, 020, 023, 025. Integration failure: SCAR-001, 004, 005, 009, 010, 011, 012, 013, 017, 021, 022. Config drift: SCAR-002, 006, 007, 008. Performance cliff: SCAR-024, only one observed.

No scar of these kinds was found in the commit subjects and the fix-commit bodies read: data corruption, race condition, schema evolution. The nearest to schema evolution is the `coverage>=7,<8` pin in SCAR-011, which is preventive.

Recurring pattern: a check that reported green without checking (SCAR-004, 010, 014, 016, 017). When adding a gate, include a test that shows it fail.

Scars with no regression test found: SCAR-004, 006, 009 (export flags), 012, 017, 022, 024, 025. SCAR-001, 002, 005, 007 and 011 are covered in part.

The retained-wheel cache scan (commits 3c0ae9c, d8c0b42) has no entry: its script and test were not read, and no failure story for it was found in the commits (UNVERIFIED).

Evidence: derived from the entries above; test search over `tests/test_workflow_validation.py`, `tests/test_check_lock_sources.py`, `tests/test_consumer_gate_uv_offline.py` and `tests/test_security_zizmor.py`, plus test-name listings of the other test files except the cache-scan one.
