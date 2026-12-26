# Changelog

All notable changes to autom8y-workflows will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Lab-runner lint R5: no credential on a runner that is not provably GitHub-hosted.**
  `scripts/lab_runner_form_lint.py` (and its copy in `security-lab-runner-lint.yml`) now
  reads every job, however it is routed. A job counts as hosted only when its `runs-on` can
  reach nothing but a GitHub-hosted runner (a standard hosted label, or a matrix of
  them); a job routed by a reusable workflow's input never does. Any other job may hold no id-token
  (job level or inherited), no stored secret but `GITHUB_TOKEN`, no `secrets:` map or
  `inherit`, no environment, no App key pair and no deploy role, or it reads
  `RED R5 OWNED-KEYED`, naming file, job and key class only. A job-token write scope, the
  repository default token, and `pull_request_target` on such a job print `WARN` lines and
  leave the exit code unchanged. R1, R3 and R4 are unchanged, but a job they admit (a keyed
  job on the pull-request-only form, or the pinned satellite caller's `secrets:` map) can
  now read RED under R5. Callers pinned to an older sha are unaffected until they bump the
  pin.
  R5 detects drift in workflow text; it is not the control that keeps credentials off a
  runner. It is advisory unless the calling check is made required, and a pull request can
  edit a workflow and its caller together. "Hosted" is read by label name alone: it assumes
  no self-hosted runner is registered with any label in `R5_HOSTED_LABELS` (the trusted set,
  listed in the script), which runner registration must guarantee. Runner-group repository
  access, required status checks and identity-provider trust conditions are the controls
  R5 sits on top of.
- **Lab-runner lint: an admitted-jobs list for R5.** A calling repository may list
  reviewed jobs in `.github/owned-runner-admitted.yml`. One row admits one job, and fixes
  the key classes it holds, its `runs-on` text or the workflow it calls with every input,
  the repository's owner, a different reviewer and the review date (format and limits in the
  script's docstring). A job with a matrix cannot be admitted. A key
  beyond the row reads `RED R5 OWNED-KEYED`; a row that no longer matches its job reads
  `RED R5 ADMIT-STALE`; a malformed file exits 2. With no file, nothing is admitted. R1, R3
  and R4 still apply to a listed job. The file records a review without proving one
  happened, so protect it by review, and include it in any path filter on the calling
  workflow: otherwise removing a row runs no check.
- **Lab-runner lint reads more strictly.** R5 counts an id-token that a called workflow's
  job inherits from a caller in the same repository, and deploy-role text anywhere in a job
  that holds another credential, or in its workflow's own keys. A workflow with a repeated key, a merge key, or a job id
  YAML does not read as text exits 2. Control characters in file text are escaped in output.

### Changed
- **BREAKING for callers that pin a new commit: lab-runner lint R1 admits the door form's
  two texts and reads `A8_LAB_DOOR` and `A8_LAB_ALIVE` as route names.** This turns some
  inputs that read GREEN before to RED: any value naming `A8_LAB_DOOR` or `A8_LAB_ALIVE` that
  is not an admitted text, and any other mention of either name in a workflow.
  `scripts/lab_runner_form_lint.py` (and its copy in `security-lab-runner-lint.yml`) now
  admits three families: today's forms, unchanged; the door form's pull-request-only cut, in
  any workflow,
  `vars.A8_LAB_DOOR == '<lab label>' && vars.A8_LAB_ALIVE == 'yes' && github.run_attempt == 1 && github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository && '<lab label>' || '<hosted label>'`;
  and the door form's full text, only in a workflow file named in the script's
  `--door-full-form-files` option,
  `vars.A8_LAB_DOOR == '<lab label>' && vars.A8_LAB_ALIVE == 'yes' && github.run_attempt == 1 && (github.event_name == 'push' || github.event_name == 'schedule' || github.event_name == 'workflow_dispatch' || github.event_name == 'merge_group' || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository)) && '<lab label>' || '<hosted label>'`.
  The door is compared with a label from the fixed set and the same literal is emitted; the
  alive word is the literal `yes`. The cut reaches the lab only on a `pull_request` from
  this repository; the full text on exactly those five events, in that order. A re-run, a
  fork's pull request and every other event take the hosted label. Any other shape reads
  `RED R1`.
  The option takes workflow file names separated by spaces or newlines, each a bare name
  under `.github/workflows`, matched whole and by letter case. With none, only the cut is
  admitted, and the full text reads `RED R1 FORM`, naming the cut. A malformed or repeated
  name, or the option given more than once, exits 2; a named file that does not exist reads
  `RED R1 NAMED-STALE`. `security-lab-runner-lint.yml` passes no list today, so through it
  the full text is admitted nowhere and only the cut is. A later change, with its own
  review, will wire the option to a caller input. Once it is wired, a file is to be named
  only if it feeds no required check and no deploy, and the pull request that names it is
  to show that read; the caller's file would sit in the same pull request, so the list
  would be a signal for its reviewer, not a control.
  A value, a strategy or any other place in a workflow that names `A8_LAB_DOOR` or
  `A8_LAB_ALIVE` (in any letter case) is now judged by R1 as one naming `A8_LAB_RUNNER` is,
  so one without the other, any other name that contains either, and an indirect reference
  read `RED R1`; before, R1 did not read them. Refusals name the route name found. A job on
  either text is a lab-routed, owned job: R4 applies as to today's forms, and R5 reads a door
  name in any `with:` value of a pinned shared caller as a runner hint, as it reads today's
  variable name. So R5 refuses sign-in rights on either text in any slot unless the job has
  a matching row in `.github/owned-runner-admitted.yml`, exactly as for today's forms; a
  `with:` value passed to a local callee is classed by the callee's jobs, as today. R3 counts
  the cut as pull-request-only and the full text as not, so a job on the full text holding
  id-token write in a workflow with any other trigger reads `RED R3 KEYED-NONPR`. As for
  today's forms, R3 reads only the job's own and its workflow's permissions: an id-token that
  a called workflow's job inherits from a local caller is not read by R3 (R5 reads it).
  Today's forms and their refusals are unchanged.
- **BREAKING for callers that pin a new commit: lab-runner lint R1 retires the short plain
  form.** `scripts/lab_runner_form_lint.py`
  (and its copy in `security-lab-runner-lint.yml`) no longer accepts
  `github.event_name == 'pull_request' && vars.A8_LAB_RUNNER || '<hosted label>'` on either
  variable name. It reads `RED R1 FORM`, and the refusal names the literal-label form to use.
  In the short form the variable's value was itself the runner label. A caller must move
  its route lines to the literal-label form before it pins this commit, or in the same
  change; a job still on the short form fails the lint at the new pin. The allow-list form
  is unchanged for now. It is the last form in which the variable's value is the runner
  label, and it is retired the same way once no caller uses it. R3, R4, R5 and `WARN R1 LAB-LABEL` are unchanged.
- **Lab-runner lint R1 admits a literal-label form.** `scripts/lab_runner_form_lint.py`
  (and its copy in `security-lab-runner-lint.yml`) now also accepts, on either admitted
  variable name,
  `vars.A8_LAB_RUNNER == '<lab label>' && github.run_attempt == 1 && github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository && '<lab label>' || '<hosted label>'`.
  The variable is only compared with a literal label and the same literal is emitted, so it
  turns the route on or off and cannot name another label. `<lab label>` is one label from a
  fixed set in the script. A re-run and a fork's pull request both take the hosted label.
  A missing term, another order, another attempt number or comparison, a second event
  clause, two different labels, or a label outside the set reads `RED R1`. The shorter
  plain form stays admitted for now. A refusal now prints forms that pass the matcher when
  filled in. R3, R4 and R5 are unchanged. New `WARN R1 LAB-LABEL` (exit code unchanged): a
  job whose `runs-on` or `with:` value names a label from that set and no admitted variable,
  which R1's form check never reads.
- **Lab-runner lint R1 admits one second variable name.** `scripts/lab_runner_form_lint.py`
  (and its copy in `security-lab-runner-lint.yml`) now also accepts
  `github.event_name == 'pull_request' && vars.A8_LAB_RUNNER_1A || '<hosted label>'`.
  Only that name, and only in the plain pull-request-only form: any other name that
  contains `A8_LAB_RUNNER`, the allow-list form on the second name, the retired plain
  form, letter-case variants and extra clauses still read `RED R1`. R3, R4 and R5 apply to
  a job on the second name exactly as to one on the first.
- **Lab-runner lint R1 admits a fixed lab-runner list.** `scripts/lab_runner_form_lint.py`
  (and its copy in `security-lab-runner-lint.yml`) now also accepts the pull-request-only
  form that checks the variable against a label list first:
  `github.event_name == 'pull_request' && contains(fromJSON('["a8-lab","a8-pr"]'), vars.A8_LAB_RUNNER) && vars.A8_LAB_RUNNER || '<hosted label>'`
  (autom8y-data#772). The list must be a compact JSON array of one or more distinct labels,
  each in `LAB_RUNNER_ALLOW` (`a8-lab`, `a8-pr`), held in the script. Every other fromJSON
  form, a label outside that set, an empty list, a missing or moved guard, swapped operands,
  `pull_request_target`, a fallback that is not a known hosted label, extra clauses and
  letter-case variants still read `RED R1`. R3, R4 and R5 are unchanged.
- **satellite-ci-reusable.yml binds the AWS account before every role assumption.**
  `vars.AWS_ACCOUNT_ID` resolves to the caller's variables, and a repository variable
  outranks the org's. lint, test, integration, convention-check and spec-check now check out
  `.github/scripts/bind_aws_account.py` and `.github/lock-sources/policy.json` at
  `inputs.autom8y_workflows_sha`, and before their `configure-aws-credentials` step require
  the variable's sha256 to equal the policy's `account_sha256` (the pin the lock-sources job
  already checks). Empty or another account fails the job before any OIDC token is
  requested. Callers pinned to an older sha are unaffected until they bump the pin.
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
