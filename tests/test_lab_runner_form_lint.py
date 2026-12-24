"""Tests for H20 shared fail-closed lab-runner form lint (scripts/lab_runner_form_lint.py
and .github/workflows/security-lab-runner-lint.yml).
"""

from __future__ import annotations

import datetime
import importlib.util
import io
import re
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "lab_runner_form_lint.py"
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "security-lab-runner-lint.yml"

_SPEC = importlib.util.spec_from_file_location("lab_runner_form_lint", SCRIPT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
lint = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(lint)

# The admitted route form (the literal-label form), with three fallbacks.
ROUTE_FORM = (
    "${{ vars.A8_LAB_RUNNER == 'ci-vm' && github.run_attempt == 1 && github.event_name == 'pull_request'"
    " && github.event.pull_request.head.repo.full_name == github.repository && 'ci-vm' || 'ubuntu-latest' }}"
)
ROUTE_FORM_SLIM = ROUTE_FORM.replace("'ubuntu-latest'", "'ubuntu-slim'")
ROUTE_FORM_EMPTY = ROUTE_FORM.replace("'ubuntu-latest'", "''")
# The short plain form, retired: it reads RED.
SHORT_FORM = "${{ github.event_name == 'pull_request' && vars.A8_LAB_RUNNER || 'ubuntu-latest' }}"
PLAIN_FORM = "${{ vars.A8_LAB_RUNNER || 'ubuntu-latest' }}"
PINNED_SAT = (
    "autom8y/autom8y-workflows/.github/workflows/satellite-ci-reusable.yml"
    "@e6cf296360ff3eed29971ba673dc4b99d12802c4"
)


def _write_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    for name, body in files.items():
        (wf_dir / name).write_text(body, encoding="utf-8")
    return tmp_path


def _run_lint(tmp_path: Path, files: dict[str, str]) -> tuple[int, str]:
    root = _write_repo(tmp_path, files)
    buf = io.StringIO()
    rc = lint.run(root, report=True, out=buf)
    return rc, buf.getvalue()


class TestWorkflowParityAndHardening:
    def test_embedded_script_matches_canonical_file(self) -> None:
        doc = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
        steps = doc["jobs"]["lab-runner-lint"]["steps"]
        run_body = str(steps[1]["run"])
        opener = "<<'LAB_RUNNER_FORM_LINT_PY'\n"
        assert opener in run_body
        embedded = (
            run_body.split(opener, 1)[1].split("\nLAB_RUNNER_FORM_LINT_PY\n", 1)[0] + "\n"
        )
        canonical = SCRIPT_PATH.read_text(encoding="utf-8")
        assert embedded == canonical
        assert "${{" not in embedded

    def test_workflow_is_hosted_keyless_and_no_bypass_inputs(self) -> None:
        doc = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
        on_block = doc.get("on", doc.get(True))
        assert set(on_block.keys()) == {"workflow_call"}
        assert not (on_block["workflow_call"] or {}).get("inputs")
        assert not (on_block["workflow_call"] or {}).get("secrets")

        jobs = doc["jobs"]
        assert list(jobs.keys()) == ["lab-runner-lint"]
        job = jobs["lab-runner-lint"]
        assert job["runs-on"] == "ubuntu-latest"
        assert job["permissions"] == {"contents": "read"}
        assert job["timeout-minutes"] <= 10
        assert job["steps"][0]["with"]["persist-credentials"] is False


class TestRulesR1R3R4:
    def test_green_on_canonical_pr_only_keyless_jobs(self, tmp_path: Path) -> None:
        rc, out = _run_lint(
            tmp_path,
            {
                "lint.yml": (
                    "on: [pull_request, push]\n"
                    "permissions:\n  contents: read\n"
                    "jobs:\n"
                    f"  a:\n    runs-on: {ROUTE_FORM}\n    steps:\n      - run: echo ok\n"
                    f"  b:\n    runs-on: {ROUTE_FORM_SLIM}\n    steps:\n      - run: echo ok\n"
                ),
                "gitleaks.yml": (
                    "on: [pull_request, push]\n"
                    "permissions:\n  contents: read\n  security-events: write\n"
                    "jobs:\n"
                    "  scan:\n"
                    "    uses: autom8y/autom8y-workflows/.github/workflows/security-gitleaks.yml@e6cf296360ff3eed29971ba673dc4b99d12802c4\n"
                    "    with:\n"
                    f"      runs_on: {ROUTE_FORM_EMPTY}\n"
                ),
            },
        )
        assert rc == 0, out
        assert "lab-runner-form-lint: GREEN" in out

    def test_keyed_pr_only_jobs_pass_r1_r3_r4_and_read_red_r5(self, tmp_path: Path) -> None:
        # R1/R3/R4 admit these two (unchanged); R5 refuses them: the PR-only form
        # reaches the lab on pull_request, so the job may hold no key at all.
        rc, out = _run_lint(
            tmp_path,
            {
                "oidc.yml": (
                    "on:\n  pull_request: {}\n  merge_group: {}\n"
                    "permissions:\n  contents: read\n  id-token: write\n"
                    "jobs:\n"
                    f"  test:\n    runs-on: {ROUTE_FORM}\n    steps:\n"
                    "      - uses: aws-actions/configure-aws-credentials@0123456789abcdef0123456789abcdef01234567\n"
                    "        with:\n          role-to-assume: arn:aws:iam::111122223333:role/github-actions-ci-read\n"
                ),
                "sat.yml": (
                    "on: [pull_request, push, workflow_dispatch]\n"
                    "jobs:\n"
                    "  ci:\n"
                    f"    uses: {PINNED_SAT}\n"
                    "    with:\n"
                    f"      test_runs_on: {ROUTE_FORM}\n"
                    f"      keyless_runs_on: {ROUTE_FORM}\n"
                    "    secrets: inherit\n"
                ),
            },
        )
        assert rc == 1, out
        assert "RED (0 R1, 0 R3, 0 R4, 2 R5;" in out
        assert "RED R5 OWNED-KEYED oidc.yml:test:" in out and "holds oidc" in out
        assert "RED R5 OWNED-KEYED sat.yml:ci:" in out and "holds inherit" in out

    @pytest.mark.parametrize(
        "bad_runs_on",
        [
            PLAIN_FORM,
            "${{ vars.A8_LAB_RUNNER }}",
            "${{ github.event_name == 'pull_request_target' && vars.A8_LAB_RUNNER || 'ubuntu-latest' }}",
            "${{ github.event_name != 'pull_request' && vars.A8_LAB_RUNNER || 'ubuntu-latest' }}",
            "${{ github.event_name == 'pull_request' || vars.A8_LAB_RUNNER || 'ubuntu-latest' }}",
            "${{ fromJSON(vars.A8_LAB_RUNNER) || 'ubuntu-latest' }}",
        ],
    )
    def test_r1_rejects_bad_runs_on_forms(self, tmp_path: Path, bad_runs_on: str) -> None:
        rc, out = _run_lint(
            tmp_path,
            {
                "bad.yml": (
                    "on: pull_request\n"
                    "permissions:\n  contents: read\n"
                    "jobs:\n"
                    f"  j:\n    runs-on: {bad_runs_on}\n    steps:\n      - run: echo x\n"
                )
            },
        )
        assert rc == 1, out
        assert "RED R1 FORM bad.yml:j:" in out

    @pytest.mark.parametrize(
        ("fallback", "reason"),
        [
            pytest.param("custom-hosted", "unknown fallback label 'custom-hosted'", id="unknown-label"),
            pytest.param("", "unknown fallback label ''", id="empty-label-on-a-runs-on"),
        ],
    )
    def test_r1_rejects_a_bad_fallback_on_the_admitted_form(self, tmp_path: Path, fallback: str, reason: str) -> None:
        """The base is the admitted form, GREEN as written; only its fallback is changed."""
        base = (
            "on: pull_request\n"
            "permissions:\n  contents: read\n"
            "jobs:\n"
            "  j:\n    runs-on: {}\n    steps:\n      - run: echo x\n"
        )
        rc, out = _run_lint(tmp_path / "base", {"ok.yml": base.format(ROUTE_FORM)})
        assert rc == 0, out
        bad = ROUTE_FORM.replace("'ubuntu-latest'", f"'{fallback}'")
        assert bad != ROUTE_FORM
        rc, out = _run_lint(tmp_path / "bad", {"bad.yml": base.format(bad)})
        assert rc == 1, out
        assert f"RED R1 FORM bad.yml:j: {reason}" in out, out

    def test_r1_rejects_strategy_reference(self, tmp_path: Path) -> None:
        rc, out = _run_lint(
            tmp_path,
            {
                "mat.yml": (
                    "on: pull_request\n"
                    "permissions:\n  contents: read\n"
                    "jobs:\n"
                    "  j:\n"
                    "    runs-on: ${{ matrix.r }}\n"
                    "    strategy:\n"
                    "      matrix:\n"
                    f'        r: ["{ROUTE_FORM}"]\n'
                    "    steps:\n      - run: echo x\n"
                )
            },
        )
        assert rc == 1, out
        assert "RED R1 STRATEGY mat.yml:j strategy:" in out

    @pytest.mark.parametrize(
        ("on_yaml", "wf_perms", "job_perms", "expect_r3"),
        [
            ("on: [pull_request, push]", "permissions:\n  id-token: write", "", True),
            ("on:\n  workflow_call: {}", "permissions:\n  id-token: write", "", True),
            ("on: [pull_request, schedule]", "permissions: write-all", "", True),
            ("on: [pull_request, push]", "", "    permissions:\n      id-token: write", True),
            ("on: pull_request", "permissions:\n  id-token: write", "", False),
            ("on: [pull_request, push]", "permissions:\n  id-token: write", "    permissions: {}", False),
        ],
    )
    def test_r3_keyed_nonpr_exact_semantics(
        self, tmp_path: Path, on_yaml: str, wf_perms: str, job_perms: str, expect_r3: bool
    ) -> None:
        rc, out = _run_lint(
            tmp_path,
            {
                "k.yml": (
                    f"{on_yaml}\n"
                    f"{wf_perms}\n"
                    "jobs:\n"
                    f"  j:\n    runs-on: {PLAIN_FORM}\n{job_perms}\n    steps:\n      - run: echo x\n"
                )
            },
        )
        assert rc == 1, out
        if expect_r3:
            assert "RED R3 KEYED-NONPR k.yml:j:" in out
        else:
            assert "R3 KEYED-NONPR" not in out

    @pytest.mark.parametrize(
        ("label", "wf_yaml", "expected_marker"),
        [
            (
                "app_private_key",
                (
                    "on: pull_request\npermissions:\n  contents: read\njobs:\n  j:\n"
                    f"    runs-on: {ROUTE_FORM}\n"
                    "    steps:\n"
                    "      - uses: actions/create-github-app-token@0123456789abcdef0123456789abcdef01234567\n"
                    "        with:\n"
                    "          app-id: ${{ secrets.APP_ID }}\n"
                    "          private-key: ${{ secrets.APP_PRIVATE_KEY }}\n"
                ),
                "app-pair",
            ),
            (
                "arbitrary_secret",
                (
                    "on: pull_request\npermissions:\n  contents: read\njobs:\n  j:\n"
                    f"    runs-on: {ROUTE_FORM}\n"
                    "    steps:\n"
                    "      - env:\n          TOK: ${{ secrets.API_TOKEN }}\n        run: echo x\n"
                ),
                "secrets.API_TOKEN",
            ),
            (
                "environment",
                (
                    "on: pull_request\npermissions:\n  contents: read\njobs:\n  j:\n"
                    f"    runs-on: {ROUTE_FORM}\n"
                    "    environment: production\n"
                    "    steps:\n      - run: echo x\n"
                ),
                "environment",
            ),
            (
                "deploy_role",
                (
                    "on: pull_request\npermissions:\n  id-token: write\njobs:\n  j:\n"
                    f"    runs-on: {ROUTE_FORM}\n"
                    "    steps:\n"
                    "      - uses: aws-actions/configure-aws-credentials@0123456789abcdef0123456789abcdef01234567\n"
                    "        with:\n"
                    "          role-to-assume: arn:aws:iam::111122223333:role/github-actions-deploy\n"
                ),
                "deploy-role",
            ),
            (
                "unpinned_reusable_with_secrets",
                (
                    "on: pull_request\njobs:\n  j:\n"
                    "    uses: autom8y/autom8y-workflows/.github/workflows/satellite-ci-reusable.yml@main\n"
                    f"    with:\n      test_runs_on: {ROUTE_FORM}\n"
                    "    secrets: inherit\n"
                ),
                "job-secrets",
            ),
        ],
    )
    def test_r4_blocks_secrets_deploy_role_and_environments(
        self, tmp_path: Path, label: str, wf_yaml: str, expected_marker: str
    ) -> None:
        rc, out = _run_lint(tmp_path, {f"{label}.yml": wf_yaml})
        assert rc == 1, out
        assert "RED R4 KEYED-JOB" in out
        assert expected_marker in out

    def test_github_token_is_not_flagged_as_stored_secret(self, tmp_path: Path) -> None:
        rc, out = _run_lint(
            tmp_path,
            {
                "tok.yml": (
                    "on: pull_request\npermissions:\n  contents: read\njobs:\n  j:\n"
                    f"    runs-on: {ROUTE_FORM}\n"
                    "    steps:\n"
                    "      - env:\n          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n        run: echo ok\n"
                )
            },
        )
        assert rc == 0, out

    def test_harness_fails_closed_on_invalid_yaml_or_missing_dir(self, tmp_path: Path) -> None:
        buf = io.StringIO()
        assert lint.run(tmp_path, out=buf) == 2
        assert "HARNESS:" in buf.getvalue()

        rc, out = _run_lint(tmp_path, {"broken.yml": "on: [\n"})
        assert rc == 2
        assert "HARNESS:" in out

    def test_harness_fails_closed_on_non_dict_jobs(self, tmp_path: Path) -> None:
        rc, out = _run_lint(tmp_path, {"badjobs.yml": "on: pull_request\njobs: []\n"})
        assert rc == 2, out
        assert "HARNESS:" in out

    def test_t1_f1_pinned_satellite_caller_still_scans_workflow_env_and_job_with(
        self, tmp_path: Path
    ) -> None:
        rc1, out1 = _run_lint(
            tmp_path,
            {
                "sat_env.yml": (
                    "on: [pull_request, push]\n"
                    "env:\n"
                    "  LEAK: ${{ secrets.PROD_KEY }}\n"
                    "jobs:\n"
                    "  ci:\n"
                    f"    uses: {PINNED_SAT}\n"
                    "    with:\n"
                    f"      test_runs_on: {ROUTE_FORM}\n"
                    "    secrets: inherit\n"
                )
            },
        )
        assert rc1 == 1, out1
        assert "RED R4 KEYED-JOB sat_env.yml:ci:" in out1
        assert "secrets.PROD_KEY" in out1

        rc2, out2 = _run_lint(
            tmp_path,
            {
                "sat_with.yml": (
                    "on: [pull_request, push]\n"
                    "jobs:\n"
                    "  ci:\n"
                    f"    uses: {PINNED_SAT}\n"
                    "    with:\n"
                    f"      test_runs_on: {ROUTE_FORM}\n"
                    "      test_env: APP_ID=${{ vars.APP_ID }}\n"
                    "    secrets: inherit\n"
                )
            },
        )
        assert rc2 == 1, out2
        assert "RED R4 KEYED-JOB sat_with.yml:ci:" in out2
        assert "app-pair" in out2

    def test_t1_f2_brace_inside_string_literal_does_not_truncate_secret_scan(
        self, tmp_path: Path
    ) -> None:
        rc, out = _run_lint(
            tmp_path,
            {
                "brace.yml": (
                    "on: pull_request\n"
                    "permissions:\n  contents: read\n"
                    "jobs:\n"
                    "  j:\n"
                    f"    runs-on: {ROUTE_FORM}\n"
                    "    steps:\n"
                    "      - env:\n"
                    "          LEAK: ${{ format('{0}', '}}') && secrets.PROD_API_KEY }}\n"
                    '        run: echo "$LEAK"\n'
                )
            },
        )
        assert rc == 1, out
        assert "RED R4 KEYED-JOB brace.yml:j:" in out
        assert "secrets.PROD_API_KEY" in out

    def test_t1_f3_deploy_role_in_env_or_custom_with_key_is_blocked(self, tmp_path: Path) -> None:
        rc, out = _run_lint(
            tmp_path,
            {
                "envrole.yml": (
                    "on: pull_request\n"
                    "permissions:\n  id-token: write\n"
                    "jobs:\n"
                    "  j:\n"
                    f"    runs-on: {ROUTE_FORM}\n"
                    "    env:\n"
                    "      ROLE: arn:aws:iam::111122223333:role/github-actions-deploy\n"
                    "    steps:\n"
                    "      - uses: aws-actions/configure-aws-credentials@0123456789abcdef0123456789abcdef01234567\n"
                    "        with:\n"
                    "          role-to-assume: ${{ env.ROLE }}\n"
                )
            },
        )
        assert rc == 1, out
        assert "RED R4 KEYED-JOB envrole.yml:j:" in out
        assert "deploy-role" in out

    def test_t1_f4_indirect_outputs_routing_is_blocked(self, tmp_path: Path) -> None:
        rc, out = _run_lint(
            tmp_path,
            {
                "indirect.yml": (
                    "on: [pull_request, push]\n"
                    "permissions:\n  contents: read\n"
                    "jobs:\n"
                    "  prep:\n"
                    "    runs-on: ubuntu-latest\n"
                    "    outputs:\n"
                    f"      r: {PLAIN_FORM}\n"
                    "    steps:\n"
                    "      - run: echo ok\n"
                )
            },
        )
        assert rc == 1, out
        assert "RED R1 INDIRECT indirect.yml:prep.outputs:" in out

    def test_t1_f5_explicit_null_job_permissions_fails_closed_for_r3(self, tmp_path: Path) -> None:
        rc, out = _run_lint(
            tmp_path,
            {
                "nullperm.yml": (
                    "on: [pull_request, push]\n"
                    "permissions:\n  contents: read\n"
                    "jobs:\n"
                    "  j:\n"
                    f"    runs-on: {PLAIN_FORM}\n"
                    "    permissions:\n"
                    "    steps:\n"
                    "      - run: echo x\n"
                )
            },
        )
        assert rc == 1, out
        assert "RED R3 KEYED-NONPR nullperm.yml:j:" in out


def _wf(jobs: dict, on: object = "pull_request", **top: object) -> str:
    doc: dict = {"on": on, **top, "jobs": jobs}
    return yaml.safe_dump(doc, sort_keys=False)


def _job(runs_on: object, **extra: object) -> dict:
    return {"runs-on": runs_on, **extra, "steps": [{"run": "echo x"}]}


OIDC = {"id-token": "write", "contents": "read"}
OTHER_VAR_FORM = (
    "${{ (github.event_name == 'pull_request' && vars.OTHER_RUNNER == 'on') "
    "&& fromJSON('[\"self-hosted\",\"linux\",\"x64\"]') || 'ubuntu-latest' }}"
)
SECOND_LAB_FORM = (
    "${{ github.event_name == 'pull_request' && needs.router.outputs.lab == 'alive' "
    "&& vars.SECOND_LAB_RUNNER || 'ubuntu-slim' }}"
)

ALLOW_LABELS = '["a8-lab","a8-pr"]'
GUARD = "github.event_name == 'pull_request'"
CONTAINS = "contains(fromJSON('" + ALLOW_LABELS + "'), vars.A8_LAB_RUNNER)"
BACKSLASH = chr(92)


def _expr(body: str) -> str:
    return "${{ " + body + " }}"


def _allow(labels: str = ALLOW_LABELS, fallback: str = "ubuntu-24.04") -> str:
    """The R1 allow-list form, filled with the given label literal and fallback."""
    return _expr(
        f"{GUARD} && contains(fromJSON('{labels}'), vars.A8_LAB_RUNNER) "
        f"&& vars.A8_LAB_RUNNER || '{fallback}'"
    )


ALLOW_772 = _allow()
SHARED_GITLEAKS = (
    "autom8y/autom8y-workflows/.github/workflows/security-gitleaks.yml"
    "@e6cf296360ff3eed29971ba673dc4b99d12802c4"
)


SECOND_VAR_FORM = ROUTE_FORM_SLIM.replace("vars.A8_LAB_RUNNER ", "vars.A8_LAB_RUNNER_1A ")
SHORT_FORM_1A = SHORT_FORM.replace("vars.A8_LAB_RUNNER ", "vars.A8_LAB_RUNNER_1A ")


class TestR1SecondVariableName:
    """A8_LAB_RUNNER_1A is admitted in the literal-label form alone."""

    def test_the_fixture_names_the_second_variable_once(self) -> None:
        assert SECOND_VAR_FORM.count("A8_LAB_RUNNER_1A") == 1 and "A8_LAB_RUNNER " not in SECOND_VAR_FORM
        assert SHORT_FORM_1A.count("A8_LAB_RUNNER_1A") == 1 and SHORT_FORM_1A != SHORT_FORM

    @pytest.mark.parametrize(
        "runs_on",
        [
            pytest.param(SECOND_VAR_FORM, id="slim-fallback"),
            pytest.param(SECOND_VAR_FORM.replace("ubuntu-slim", "ubuntu-latest"), id="latest-fallback"),
        ],
    )
    def test_second_name_in_the_literal_form_is_green(self, tmp_path: Path, runs_on: str) -> None:
        body = _wf({"j": _job(runs_on)}, on=["pull_request", "push"], permissions={"contents": "read"})
        rc, out = _run_lint(tmp_path, {"gates.yml": body})
        assert rc == 0, out
        assert "lab-runner-form-lint: GREEN (moved jobs 1," in out

    def test_second_name_in_a_with_input_takes_an_empty_fallback(self, tmp_path: Path) -> None:
        ok, detail = lint._valid_pr_form(
            SECOND_VAR_FORM.replace("'ubuntu-slim'", "''"), allow_empty_fallback=True
        )
        assert (ok, detail) == (True, "")
        ok, _ = lint._valid_pr_form(
            SECOND_VAR_FORM.replace("'ubuntu-slim'", "''"), allow_empty_fallback=False
        )
        assert not ok

    @pytest.mark.parametrize(
        "runs_on",
        [
            pytest.param(SECOND_VAR_FORM.replace("_1A", "_1B"), id="third-name"),
            pytest.param(SECOND_VAR_FORM.replace("_1A", "_2"), id="other-suffix"),
            pytest.param(SECOND_VAR_FORM.replace("_1A", "_1A_X"), id="longer-name"),
            pytest.param(SECOND_VAR_FORM.replace("_1A", "_1a"), id="lower-suffix"),
            pytest.param(SECOND_VAR_FORM.replace("A8_LAB_RUNNER_1A", "a8_lab_runner_1a"), id="lower-name"),
            pytest.param(SECOND_VAR_FORM.replace("github.event_name == 'pull_request' && ", ""), id="no-event-term"),
            pytest.param(SHORT_FORM_1A, id="short-plain-form"),
            pytest.param(SHORT_FORM_1A.replace("github.event_name == 'pull_request' && ", ""), id="retired-plain"),
            pytest.param(SECOND_VAR_FORM.replace("'pull_request'", "'pull_request_target'"), id="pull-request-target"),
            pytest.param(SECOND_VAR_FORM.replace(" == ", " != "), id="negated-guard"),
            pytest.param(SECOND_VAR_FORM.replace("ubuntu-slim", "self-hosted"), id="unknown-fallback"),
            pytest.param(SECOND_VAR_FORM.replace(" || ", " && vars.X || "), id="extra-clause"),
            pytest.param(
                "${{ github.event_name == 'pull_request' && contains(fromJSON('[\"a8-lab\"]'), "
                "vars.A8_LAB_RUNNER_1A) && vars.A8_LAB_RUNNER_1A || 'ubuntu-slim' }}",
                id="allow-list-form-on-second-name",
            ),
            pytest.param(
                "${{ github.event_name == 'pull_request' && contains(fromJSON('[\"a8-lab\"]'), "
                "vars.A8_LAB_RUNNER) && vars.A8_LAB_RUNNER_1A || 'ubuntu-slim' }}",
                id="allow-list-checks-first-yields-second",
            ),
        ],
    )
    def test_every_other_shape_of_a_second_name_is_red(self, tmp_path: Path, runs_on: str) -> None:
        body = _wf({"j": _job(runs_on)}, on=["pull_request", "push"], permissions={"contents": "read"})
        rc, out = _run_lint(tmp_path, {"gates.yml": body})
        assert rc == 1, out
        assert "RED R1" in out

    def test_second_name_outside_runs_on_is_red(self, tmp_path: Path) -> None:
        job = _job("ubuntu-latest", env={"R": "${{ vars.A8_LAB_RUNNER_1A }}"})
        rc, out = _run_lint(tmp_path, {"gates.yml": _wf({"j": job})})
        assert rc == 1, out
        assert "RED R1" in out

    def test_keyed_second_name_job_reads_like_the_first(self, tmp_path: Path) -> None:
        keyed = _wf({"j": _job(SECOND_VAR_FORM)}, on=["pull_request", "push"], permissions=OIDC)
        first = keyed.replace("A8_LAB_RUNNER_1A", "A8_LAB_RUNNER")
        rc_second, out_second = _run_lint(tmp_path / "second", {"gates.yml": keyed})
        rc_first, out_first = _run_lint(tmp_path / "first", {"gates.yml": first})
        assert rc_second == rc_first, (out_second, out_first)
        assert rc_second == 1
        assert "R5 OWNED-KEYED" in out_second

    def test_a_stored_value_on_a_second_name_job_is_red_r4(self, tmp_path: Path) -> None:
        job = _job(SECOND_VAR_FORM, env={"T": "${{ secrets.SOME_VALUE }}"})
        rc, out = _run_lint(tmp_path, {"gates.yml": _wf({"j": job}, permissions={"contents": "read"})})
        assert rc == 1, out
        assert "RED R4" in out


class TestR1AllowListForm:
    def test_helper_builds_the_772_form_byte_for_byte(self) -> None:
        assert ALLOW_772 == (
            "${{ github.event_name == 'pull_request' && "
            "contains(fromJSON('[\"a8-lab\",\"a8-pr\"]'), vars.A8_LAB_RUNNER) && "
            "vars.A8_LAB_RUNNER || 'ubuntu-24.04' }}"
        )

    def test_allow_set_is_fixed_in_the_lint(self) -> None:
        assert lint.LAB_RUNNER_ALLOW == frozenset({"a8-lab", "a8-pr"})

    @pytest.mark.parametrize(
        "runs_on",
        [
            pytest.param(ALLOW_772, id="772-form"),
            pytest.param(_allow('["a8-pr","a8-lab"]'), id="reordered"),
            pytest.param(_allow('["a8-lab"]'), id="one-label"),
            pytest.param(_allow('["a8-pr"]', "ubuntu-latest"), id="other-label-other-fallback"),
            pytest.param(_allow(fallback="ubuntu-slim"), id="slim-fallback"),
        ],
    )
    def test_allow_list_form_is_green(self, tmp_path: Path, runs_on: str) -> None:
        body = _wf(
            {"j": _job(runs_on)}, on=["pull_request", "push"], permissions={"contents": "read"}
        )
        rc, out = _run_lint(tmp_path, {"lint-guards.yml": body})
        assert rc == 0, out
        assert "lab-runner-form-lint: GREEN (moved jobs 1," in out

    def test_allow_list_form_in_a_with_input_takes_an_empty_fallback(self, tmp_path: Path) -> None:
        good = _wf(
            {"scan": {"uses": SHARED_GITLEAKS, "with": {"runs_on": _allow(fallback="")}}},
            permissions={"contents": "read"},
        )
        rc, out = _run_lint(tmp_path, {"sat.yml": good})
        assert rc == 0, out

        bad = _wf(
            {"scan": {"uses": SHARED_GITLEAKS, "with": {"runs_on": _allow('["a8-lab","ci-vm"]', "")}}},
            permissions={"contents": "read"},
        )
        rc, out = _run_lint(tmp_path, {"sat.yml": bad})
        assert rc == 1, out
        assert "RED R1 FORM sat.yml:scan with.runs_on:" in out

    def test_keyed_allow_list_job_reads_like_the_pr_only_form(self, tmp_path: Path) -> None:
        good = _wf({"j": _job(ALLOW_772)}, on=["pull_request", "push"], permissions=OIDC)
        rc, out = _run_lint(tmp_path, {"k.yml": good})
        assert rc == 1, out
        assert "RED (0 R1, 0 R3, 0 R4, 1 R5;" in out

        bad = _wf(
            {"j": _job(_allow('["a8-lab","ci-vm"]'))}, on=["pull_request", "push"], permissions=OIDC
        )
        rc, out = _run_lint(tmp_path, {"k.yml": bad})
        assert rc == 1, out
        assert "RED R1 FORM k.yml:j:" in out and "RED R3 KEYED-NONPR k.yml:j:" in out

    @pytest.mark.parametrize(
        "runs_on",
        [
            # fromJSON over a variable, or with no allow-list check
            pytest.param(
                _expr(
                    f"{GUARD} && contains(fromJSON(vars.A8_LAB_ALLOW), vars.A8_LAB_RUNNER) "
                    "&& vars.A8_LAB_RUNNER || 'ubuntu-24.04'"
                ),
                id="fromjson-of-a-variable",
            ),
            pytest.param(
                _expr(f"{GUARD} && fromJSON(vars.A8_LAB_RUNNER) || 'ubuntu-24.04'"),
                id="fromjson-of-the-runner-variable",
            ),
            # labels outside the fixed set, and malformed label lists
            pytest.param(_allow('["a8-lab","self-hosted"]'), id="label-self-hosted"),
            pytest.param(_allow('["ci-vm"]'), id="label-ci-vm"),
            pytest.param(_allow('["a8-lab","a8-pr","ci-vm"]'), id="label-beyond-set"),
            pytest.param(_allow("[]"), id="empty-array"),
            pytest.param(_allow(""), id="empty-literal"),
            pytest.param(_allow("a8-lab"), id="not-json"),
            pytest.param(_allow('"a8-lab"'), id="json-string"),
            pytest.param(_allow('{"a8-lab":1}'), id="json-object"),
            pytest.param(_allow('["a8-lab",1]'), id="number-element"),
            pytest.param(_allow('["a8-lab",null]'), id="null-element"),
            pytest.param(_allow('[["a8-lab"]]'), id="nested-array"),
            pytest.param(_allow('["a8-lab","a8-lab"]'), id="duplicate-label"),
            pytest.param(_allow('["a8-lab", "a8-pr"]'), id="spaced-json"),
            pytest.param(_allow('["' + BACKSLASH + 'u00618-lab"]'), id="escaped-label"),
            pytest.param(_allow("[\"a8-lab\",\"a8''pr\"]"), id="quote-in-literal"),
            # missing or misplaced PR guard, swapped operands, pull_request_target
            pytest.param(_expr(f"{CONTAINS} && vars.A8_LAB_RUNNER || 'ubuntu-24.04'"), id="no-pr-guard"),
            pytest.param(
                _expr(f"{CONTAINS} && {GUARD} && vars.A8_LAB_RUNNER || 'ubuntu-24.04'"),
                id="guard-after-contains",
            ),
            pytest.param(
                _expr(
                    f"{GUARD} && contains(vars.A8_LAB_RUNNER, fromJSON('{ALLOW_LABELS}')) "
                    "&& vars.A8_LAB_RUNNER || 'ubuntu-24.04'"
                ),
                id="contains-operands-swapped",
            ),
            pytest.param(
                _expr(f"'pull_request' == github.event_name && {CONTAINS} && vars.A8_LAB_RUNNER || 'ubuntu-24.04'"),
                id="guard-operands-swapped",
            ),
            pytest.param(
                _expr(f"{GUARD} && vars.A8_LAB_RUNNER && {CONTAINS} || 'ubuntu-24.04'"),
                id="value-before-contains",
            ),
            pytest.param(
                _expr(f"'ubuntu-24.04' || {GUARD} && {CONTAINS} && vars.A8_LAB_RUNNER"),
                id="fallback-first",
            ),
            pytest.param(
                ALLOW_772.replace("'pull_request'", "'pull_request_target'"), id="pull-request-target"
            ),
            pytest.param(ALLOW_772.replace(" == ", " != "), id="negated-guard"),
            pytest.param(
                _expr(f"{GUARD} || {CONTAINS} && vars.A8_LAB_RUNNER || 'ubuntu-24.04'"), id="or-for-and"
            ),
            # fallback not a known hosted label
            pytest.param(_allow(fallback="self-hosted"), id="fallback-self-hosted"),
            pytest.param(_allow(fallback="a8-lab"), id="fallback-lab-label"),
            pytest.param(_allow(fallback="custom-hosted"), id="fallback-custom"),
            pytest.param(_allow(fallback=""), id="empty-fallback-on-runs-on"),
            # extra clauses or text
            pytest.param(
                _expr(f"{GUARD} && {CONTAINS} && vars.A8_LAB_RUNNER || 'ubuntu-24.04' || 'ubuntu-latest'"),
                id="second-fallback",
            ),
            pytest.param(
                _expr(f"{GUARD} && github.actor != 'x' && {CONTAINS} && vars.A8_LAB_RUNNER || 'ubuntu-24.04'"),
                id="extra-clause",
            ),
            pytest.param(
                _expr(f"{GUARD} && {CONTAINS} && {CONTAINS} && vars.A8_LAB_RUNNER || 'ubuntu-24.04'"),
                id="second-contains",
            ),
            pytest.param(
                _expr(f"({GUARD} && {CONTAINS}) && vars.A8_LAB_RUNNER || 'ubuntu-24.04'"), id="parenthesized"
            ),
            pytest.param(
                _expr(f"{GUARD} && {CONTAINS} && vars.OTHER_RUNNER || 'ubuntu-24.04'"), id="other-variable-routes"
            ),
            pytest.param(
                ALLOW_772.replace("vars.A8_LAB_RUNNER)", "vars.OTHER_RUNNER)"), id="other-variable-checked"
            ),
            pytest.param(ALLOW_772 + " ", id="trailing-space"),
            pytest.param(ALLOW_772.replace("&& contains", "&&  contains"), id="double-space"),
            # letter-case variants
            pytest.param(ALLOW_772.replace("vars.A8_LAB_RUNNER", "vars.a8_lab_runner"), id="lower-variable"),
            pytest.param(
                ALLOW_772.replace("vars.A8_LAB_RUNNER)", "vars.a8_lab_runner)"), id="lower-variable-in-contains"
            ),
            pytest.param(ALLOW_772.replace("vars.", "VARS."), id="upper-vars"),
            pytest.param(ALLOW_772.replace("fromJSON", "FROMJSON"), id="upper-fromjson"),
            pytest.param(ALLOW_772.replace("fromJSON", "fromjson"), id="lower-fromjson"),
            pytest.param(ALLOW_772.replace("contains(", "Contains("), id="title-contains"),
            pytest.param(ALLOW_772.replace("'pull_request'", "'PULL_REQUEST'"), id="upper-event"),
            pytest.param(ALLOW_772.replace("github.event_name", "GITHUB.EVENT_NAME"), id="upper-context"),
            pytest.param(_allow('["A8-LAB","a8-pr"]'), id="upper-label"),
            pytest.param(_allow(fallback="Ubuntu-24.04"), id="upper-fallback"),
        ],
    )
    def test_looser_allow_list_forms_read_red_r1(self, tmp_path: Path, runs_on: str) -> None:
        body = _wf({"j": _job(runs_on)}, permissions={"contents": "read"})
        rc, out = _run_lint(tmp_path, {"bad.yml": body})
        assert rc == 1, out
        assert "RED R1 FORM bad.yml:j:" in out

    @pytest.mark.parametrize(
        ("labels", "reason"),
        [
            ('["a8-lab","ci-vm"]', "outside"),
            ("[]", "non-empty"),
            ('["a8-lab",1]', "strings only"),
            ('["a8-pr","a8-pr"]', "repeats"),
            ('["a8-lab", "a8-pr"]', "compact"),
            ('["' + BACKSLASH + 'u00618-lab"]', "compact"),
            ("a8-lab", "not a JSON array"),
        ],
    )
    def test_each_label_list_fault_names_its_reason(self, labels: str, reason: str) -> None:
        ok, detail = lint._valid_pr_form(_allow(labels), allow_empty_fallback=False)
        assert not ok and reason in detail, detail

    def test_case_variant_runs_on_key_fails_closed(self, tmp_path: Path) -> None:
        body = _wf({"j": {"Runs-On": ALLOW_772, "steps": [{"run": "echo x"}]}})
        rc, out = _run_lint(tmp_path, {"case.yml": body})
        assert rc == 2, out
        assert "HARNESS:" in out and "only by case" in out


class TestRuleR5:
    @pytest.mark.parametrize(
        "runs_on",
        [
            ROUTE_FORM,
            PLAIN_FORM,
            OTHER_VAR_FORM,
            SECOND_LAB_FORM,
            "${{ vars.ANY_NEW_RUNNER }}",
            "self-hosted",
            "some-lab-label",
            ["self-hosted", "linux"],
            ["ubuntu-latest", "self-hosted"],
            {"group": "any-group"},
            {"group": "any-group", "labels": ["ubuntu-latest"]},
            {"labels": ["self-hosted"]},
            "${{ inputs.runner }}",
        ],
    )
    def test_every_route_not_provably_hosted_is_owned(self, tmp_path: Path, runs_on: object) -> None:
        rc, out = _run_lint(tmp_path, {"r.yml": _wf({"j": _job(runs_on, permissions=OIDC)})})
        assert rc == 1, out
        assert "RED R5 OWNED-KEYED r.yml:j:" in out and "holds oidc" in out

    @pytest.mark.parametrize(
        "runs_on",
        [
            "ubuntu-latest",
            "ubuntu-slim",
            "ubuntu-24.04",
            "ubuntu-24.04-arm",
            "macos-latest",
            "windows-latest",
            ["ubuntu-slim"],
            {"labels": "ubuntu-latest"},
            {"labels": ["macos-14"]},
        ],
    )
    def test_keyed_job_on_a_hosted_label_is_green(self, tmp_path: Path, runs_on: object) -> None:
        job = _job(
            runs_on,
            permissions=OIDC,
            environment="production",
            env={"K": "${{ secrets.ANY_STORED_VALUE }}"},
        )
        rc, out = _run_lint(tmp_path, {"h.yml": _wf({"j": job}, on=["pull_request", "push"])})
        assert rc == 0, out
        assert "R5" not in out.replace("0 R5", "")

    def test_keyed_bare_hosted_job_with_inherited_oidc_is_green(self, tmp_path: Path) -> None:
        # The shape of a keyed test job kept hosted on every event.
        rc, out = _run_lint(
            tmp_path,
            {"svc.yml": _wf({"test": _job("ubuntu-latest")}, on={"workflow_call": {}}, permissions=OIDC)},
        )
        assert rc == 0, out

    def test_matrix_runner_is_hosted_only_when_every_value_is(self, tmp_path: Path) -> None:
        hosted = {"matrix": {"os": ["ubuntu-latest", "macos-latest"], "include": [{"os": "windows-latest"}]}}
        rc, out = _run_lint(
            tmp_path, {"m.yml": _wf({"j": _job("${{ matrix.os }}", permissions=OIDC, strategy=hosted)})}
        )
        assert rc == 0, out
        for strategy in (
            {"matrix": {"os": ["ubuntu-latest", "self-hosted"]}},
            {"matrix": {"os": ["ubuntu-latest"], "include": [{"os": "self-hosted"}]}},
            {"matrix": "${{ fromJSON(vars.M) }}"},
        ):
            rc, out = _run_lint(
                tmp_path,
                {"m.yml": _wf({"j": _job("${{ matrix.os }}", permissions=OIDC, strategy=strategy)})},
            )
            assert rc == 1, (strategy, out)
            assert "RED R5 OWNED-KEYED m.yml:j:" in out

    @pytest.mark.parametrize(
        ("top", "job_extra", "cls"),
        [
            ({}, {"permissions": {"id-token": "write"}}, "oidc"),
            ({}, {"permissions": "write-all"}, "oidc"),
            ({}, {"permissions": None}, "oidc"),
            ({"permissions": None}, {}, "oidc"),
            ({"permissions": {"id-token": "write"}}, {}, "oidc"),
            ({}, {"env": {"K": "${{ secrets.ANY_STORED_VALUE }}"}}, "store"),
            ({"env": {"K": "${{ secrets.ANY_STORED_VALUE }}"}}, {}, "store"),
            ({}, {"env": {"K": "${{ toJSON(secrets) }}"}}, "store"),
            ({}, {"environment": "production"}, "environment"),
            ({}, {"env": {"A": "${{ vars.APP_ID }}"}}, "app-pair"),
            ({}, {"env": {"R": "arn:aws:iam::111122223333:role/github-actions-deploy"}}, "deploy-role"),
        ],
    )
    def test_each_key_class_on_an_owned_job_reads_red_without_naming_a_stored_value(
        self, tmp_path: Path, top: dict, job_extra: dict, cls: str
    ) -> None:
        rc, out = _run_lint(tmp_path, {"k.yml": _wf({"j": _job("self-hosted", **job_extra)}, **top)})
        assert rc == 1, out
        assert "RED R5 OWNED-KEYED k.yml:j:" in out
        assert cls in out.split("RED R5 OWNED-KEYED k.yml:j:", 1)[1].splitlines()[0]
        assert "ANY_STORED_VALUE" not in out

    def test_workflow_level_oidc_is_inherited_two_sided(self, tmp_path: Path) -> None:
        rc, out = _run_lint(
            tmp_path, {"w.yml": _wf({"j": _job("self-hosted")}, permissions={"id-token": "write"})}
        )
        assert rc == 1, out
        assert "RED R5 OWNED-KEYED w.yml:j:" in out and "holds oidc" in out
        rc, out = _run_lint(tmp_path, {"w.yml": _wf({"j": _job("self-hosted")}, permissions={"contents": "read"})})
        assert rc == 0, out

    def test_job_token_is_not_a_stored_value_on_an_owned_job(self, tmp_path: Path) -> None:
        job = _job("self-hosted", permissions={"contents": "read"}, env={"GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}"})
        rc, out = _run_lint(tmp_path, {"t.yml": _wf({"j": job})})
        assert rc == 0, out

    def test_reusable_callers_no_exemption_for_a_pinned_secrets_map(self, tmp_path: Path) -> None:
        caller = {
            "uses": PINNED_SAT,
            "with": {"test_runs_on": ROUTE_FORM},
            "secrets": {"TOKEN": "${{ secrets.ANY_STORED_VALUE }}"},
        }
        rc, out = _run_lint(tmp_path, {"c.yml": _wf({"ci": caller}, permissions={"contents": "read"})})
        assert rc == 1, out
        r5_line = next(line for line in out.splitlines() if line.startswith("RED R5 OWNED-KEYED c.yml:ci:"))
        assert "store" in r5_line
        assert "ANY_STORED_VALUE" not in r5_line

    def test_shared_pinned_reusable_is_owned_only_through_a_runner_input(self, tmp_path: Path) -> None:
        shared = (
            "autom8y/autom8y-workflows/.github/workflows/security-gitleaks.yml"
            "@0123456789abcdef0123456789abcdef01234567"
        )
        for with_map, expect in (
            ({"runs_on": "self-hosted"}, 1),
            ({"runner": "${{ vars.ANY_RUNNER }}"}, 1),
            ({"label": "self-hosted"}, 1),
            ({"runs_on": ROUTE_FORM}, 1),
            ({"runs_on": "ubuntu-latest"}, 0),
            ({"runs_on": ""}, 0),
            ({"version": "${{ github.sha }}"}, 0),
            ({}, 0),
        ):
            caller = {"uses": shared, "with": with_map, "secrets": "inherit"}
            rc, out = _run_lint(tmp_path, {"c.yml": _wf({"ci": caller}, permissions={"contents": "read"})})
            assert rc == expect, (with_map, out)

    @pytest.mark.parametrize(
        "uses",
        [
            "someorg/somerepo/.github/workflows/x.yml@0123456789abcdef0123456789abcdef01234567",
            "autom8y/autom8y-workflows/.github/workflows/security-gitleaks.yml@main",
        ],
    )
    def test_other_remote_callee_holding_a_key_is_owned(self, tmp_path: Path, uses: str) -> None:
        keyed = {"uses": uses, "with": {"runs_on": "ubuntu-latest"}, "secrets": "inherit"}
        rc, out = _run_lint(tmp_path, {"c.yml": _wf({"ci": keyed}, permissions={"contents": "read"})})
        assert rc == 1, out
        assert "RED R5 OWNED-KEYED c.yml:ci:" in out and "inherit" in out
        keyless = {"uses": uses, "with": {"runs_on": "ubuntu-latest"}}
        rc, out = _run_lint(tmp_path, {"c.yml": _wf({"ci": keyless}, permissions={"contents": "read"})})
        assert rc == 0, out

    def test_input_routed_job_is_owned_even_with_a_hosted_local_caller(self, tmp_path: Path) -> None:
        # A caller in another repository can pass any label, so a keyed job whose
        # runs-on is an input reads RED in its own file.
        callee = _wf(
            {"j": _job("${{ inputs.runner }}", permissions=OIDC)},
            on={"workflow_call": {"inputs": {"runner": {"type": "string", "default": "ubuntu-latest"}}}},
        )
        caller = _wf(
            {"call": {"uses": "./.github/workflows/callee.yml", "with": {"runner": "ubuntu-latest"}}},
            permissions={"contents": "read"},
        )
        rc, out = _run_lint(tmp_path, {"callee.yml": callee, "caller.yml": caller})
        assert rc == 1, out
        assert "RED R5 OWNED-KEYED callee.yml:j:" in out
        assert "caller.yml:call" not in out.split("WARN", 1)[0]

    def test_local_caller_is_classed_through_its_callee(self, tmp_path: Path) -> None:
        hosted_callee = _wf({"j": _job("ubuntu-latest")}, on={"workflow_call": {}})
        owned_callee = _wf({"j": _job("self-hosted")}, on={"workflow_call": {}})
        for callee, expect in ((hosted_callee, 0), (owned_callee, 1)):
            caller = _wf(
                {"call": {"uses": "./.github/workflows/callee.yml", "secrets": "inherit"}},
                permissions={"contents": "read"},
            )
            rc, out = _run_lint(tmp_path, {"callee.yml": callee, "caller.yml": caller})
            assert rc == expect, out
            if expect:
                assert "RED R5 OWNED-KEYED caller.yml:call:" in out and "inherit" in out

    @pytest.mark.parametrize(
        "body",
        [
            "on: pull_request\nJobs:\n  j:\n    runs-on: self-hosted\n    steps:\n      - run: echo x\n",
            "on: pull_request\njobs:\n  j:\n    runs-on: self-hosted\n    Environment: prod\n"
            "    steps:\n      - run: echo x\n",
            "on: pull_request\njobs:\n  j:\n    runs-on: self-hosted\n    permissions:\n"
            "      ID-TOKEN: write\n    steps:\n      - run: echo x\n",
        ],
    )
    def test_case_variant_keys_fail_closed(self, tmp_path: Path, body: str) -> None:
        rc, out = _run_lint(tmp_path, {"case.yml": body})
        assert rc == 2, out
        assert "HARNESS:" in out and "only by case" in out

    def test_workflow_env_given_as_an_expression_is_scanned(self, tmp_path: Path) -> None:
        body = _wf({"j": _job("self-hosted", permissions={"contents": "read"})}, env="${{ fromJSON(secrets.ALL) }}")
        rc, out = _run_lint(tmp_path, {"e.yml": body})
        assert rc == 1, out
        assert "RED R5 OWNED-KEYED e.yml:j:" in out and "store" in out

    @staticmethod
    def _reusable_faults(doc: dict) -> list[str]:
        """Why a reusable breaks the premise behind SHARED_REUSABLE_RE: it picks a
        non-hosted runner only through an input RUNNER_KEY_RE names, falls back to a
        hosted label, sets every job's permissions, and calls no other repository."""
        hosted_choice_inputs = {"runner_size"}
        if lint.CALL_EVENT not in lint._event_names(doc):
            return []
        faults = []
        declared = lint._declared_inputs(doc)
        for job_id, job in lint.jobs_of(doc).items():
            if job.get("permissions", doc.get("permissions")) is None:
                faults.append(f"{job_id}: sets no permissions")
            if not str(job.get("uses", lint.LOCAL_CALL_PREFIX)).startswith(lint.LOCAL_CALL_PREFIX):
                faults.append(f"{job_id}: calls another repository")
            runs_on = job.get("runs-on")
            if runs_on is None or lint._literal_hosted(runs_on):
                continue
            text = str(runs_on)
            refs = set(re.findall(r"inputs\.([A-Za-z_][A-Za-z0-9_-]*)", text))
            if not refs or "vars." in text or "matrix." in text or "|| 'ubuntu-" not in text:
                faults.append(f"{job_id}: runner not chosen by input with a hosted fallback")
            for ref in refs - hosted_choice_inputs:
                default = (declared.get(ref) or {}).get("default")
                if not lint.RUNNER_KEY_RE.search(ref):
                    faults.append(f"{job_id}: input {ref} does not name a runner")
                if default not in (None, "") and not lint._literal_hosted(default):
                    faults.append(f"{job_id}: input {ref} defaults to {default!r}")
        return faults

    def test_this_repository_routes_reusable_runners_only_through_runner_named_inputs(self) -> None:
        faults = {
            name: found
            for name, doc in lint.load_workflows(REPO_ROOT).items()
            if (found := self._reusable_faults(doc))
        }
        assert faults == {}

    @pytest.mark.parametrize("on", ["workflow_call", ["workflow_call"], {"workflow_call": None}])
    def test_the_premise_check_catches_planted_breaks(self, on: object) -> None:
        read = {"contents": "read"}
        by_input = "${{ inputs.runs_on || 'ubuntu-latest' }}"
        good = {"runs-on": by_input, "permissions": read}
        assert self._reusable_faults({"on": on, "jobs": {"j": good}}) == []
        for bad in (
            {"runs-on": "self-hosted", "permissions": read},
            {"runs-on": "ubuntu-latest"},
            {"uses": REMOTE_CALL, "permissions": read},
            {"runs-on": "${{ inputs.pool || 'ubuntu-latest' }}", "permissions": read},
        ):
            assert self._reusable_faults({"on": on, "jobs": {"j": bad}}), bad
        call = {"workflow_call": {"inputs": {"runs_on": {"default": "self-hosted"}}}}
        assert self._reusable_faults({"on": call, "jobs": {"j": good}})

    def test_callee_with_no_local_caller_is_owned(self, tmp_path: Path) -> None:
        callee = _wf(
            {"j": _job("${{ inputs.runner }}", permissions=OIDC)},
            on={"workflow_call": {"inputs": {"runner": {"type": "string", "default": "ubuntu-latest"}}}},
        )
        rc, out = _run_lint(tmp_path, {"callee.yml": callee})
        assert rc == 1, out
        assert "RED R5 OWNED-KEYED callee.yml:j:" in out

    def test_warnings_leave_the_exit_code_unchanged(self, tmp_path: Path) -> None:
        rc, out = _run_lint(
            tmp_path,
            {
                "w1.yml": _wf({"j": _job("self-hosted", permissions={"contents": "write"})}),
                "w2.yml": _wf({"j": _job("self-hosted")}),
                "w3.yml": _wf({"j": _job("self-hosted", permissions={"contents": "read"})}, on="pull_request_target"),
                "w4.yml": _wf({"j": _job("ubuntu-latest")}, on="pull_request_target"),
            },
        )
        assert rc == 0, out
        assert "WARN R5 OWNED-TOKEN w1.yml:j: write:contents" in out
        assert "WARN R5 OWNED-TOKEN w2.yml:j: default-token" in out
        assert "WARN R5 OWNED-PRT w3.yml:j:" in out
        assert "w4.yml" not in out


ADMIT_REL = ".github/owned-runner-admitted.yml"
REMOTE_CALL = "some-org/some-repo/.github/workflows/deploy.yml@" + "a" * 40
LOCAL_CALL = "./.github/workflows/callee.yml"


def _row(**over: object) -> dict:
    """A valid row for deploy.yml:deploy; a None value drops the field."""
    row = {
        "file": "deploy.yml",
        "job": "deploy",
        "holds": ["oidc"],
        "runner": "self-hosted",
        "owner": "team-a",
        "reviewer": "team-b",
        "date": datetime.date(2026, 1, 31),
        **over,
    }
    return {k: v for k, v in row.items() if v is not None}


def _lint(tmp_path: Path, files: dict[str, str], rows: object = None, raw: str | None = None) -> tuple[int, str]:
    root = _write_repo(tmp_path, files)
    if rows is not None or raw is not None:
        text = raw if raw is not None else yaml.safe_dump({"admitted": rows})
        (root / ADMIT_REL).write_text(text, encoding="utf-8")
    out = io.StringIO()
    return lint.run(root, out=out), out.getvalue()


def _deploy(runs_on: object = "self-hosted", **job: object) -> dict[str, str]:
    job.setdefault("permissions", OIDC)
    return {"deploy.yml": _wf({"deploy": _job(runs_on, **job)}, on="push")}


class TestAdmittedJobs:
    def test_list_is_two_sided(self, tmp_path: Path) -> None:
        assert _lint(tmp_path / "none", _deploy())[0] == 1
        assert _lint(tmp_path / "empty", _deploy(), [])[0] == 1
        code, out = _lint(tmp_path / "listed", _deploy(), [_row()])
        assert code == 0, out
        assert "ADMITTED R5 deploy.yml:deploy: holds oidc" in out
        assert "admitted jobs 1" in out

    def test_row_admits_only_its_own_job(self, tmp_path: Path) -> None:
        keyed = _job("self-hosted", permissions=OIDC)
        files = {"deploy.yml": _wf({"deploy": keyed, "other": keyed}), "more.yml": _wf({"deploy": keyed})}
        code, out = _lint(tmp_path, files, [_row()])
        assert code == 1
        assert "OWNED-KEYED deploy.yml:other" in out and "OWNED-KEYED more.yml:deploy" in out
        assert "OWNED-KEYED deploy.yml:deploy" not in out

    def test_key_beyond_the_row_reads_red(self, tmp_path: Path) -> None:
        code, out = _lint(tmp_path, _deploy(environment="production"), [_row()])
        assert code == 1
        assert "holds environment beyond its admitted row" in out
        assert "ADMITTED R5" not in out

    @pytest.mark.parametrize(
        "row, job",
        [
            (_row(job="gone"), {}),
            (_row(file="gone.yml"), {}),
            (_row(holds=["oidc", "store"]), {}),
            (_row(runner="ubuntu-latest"), {"runs_on": "ubuntu-latest"}),
            (_row(), {"permissions": {"contents": "read"}}),
            (_row(), {"runs_on": "other-owned"}),
            (_row(), {"runs_on": ["self-hosted"]}),
            (_row(runner=None, calls=REMOTE_CALL), {}),
            (_row(), {"strategy": {"matrix": {"leg": ["a"]}}}),
            (_row(), {"strategy": "${{ fromJSON(inputs.legs) }}"}),
        ],
    )
    def test_row_that_no_longer_matches_reads_red(self, tmp_path: Path, row: dict, job: dict) -> None:
        code, out = _lint(tmp_path, _deploy(**job), [row])
        assert code == 1
        assert "R5 ADMIT-STALE" in out and "ADMITTED R5" not in out

    @pytest.mark.parametrize(
        "rows",
        [
            [_row(reviewer=None)],
            [_row(runner=None)],
            [_row(runner=[])],
            [_row(calls=REMOTE_CALL)],
            [{**_row(), "with": {"a": "b"}}],
            [_row(reviewer="Team-A ")],
            [_row(owner="")],
            [_row(owner=7)],
            [_row(date="2026-01-31")],
            [_row(date=datetime.datetime(2026, 1, 31))],
            [_row(holds=[])],
            [_row(holds=["everything"])],
            [_row(holds="oidc")],
            [_row(holds={"oidc": 1})],
            [_row(note="extra")],
            [_row(job="a b")],
            [_row(job="x\n::error::forged")],
            [_row(file="../deploy.yml")],
            [_row(calls="some-org/some-repo/.github/workflows/deploy.yml@main")],
            [_row(), _row()],
            ["deploy.yml"],
            {"file": "deploy.yml"},
        ],
    )
    def test_malformed_list_is_a_harness_error(self, tmp_path: Path, rows: object) -> None:
        code, out = _lint(tmp_path, _deploy(), rows)
        assert code == 2, out
        assert out.count("\n") == 1

    @pytest.mark.parametrize(
        "raw",
        [
            "",
            "admitted:\n",
            "admitted: [",
            "Admitted: []\n",
            "admitted: []\nextra: 1\n",
            "admitted: []\nadmitted: []\n",
            "admitted:\n  - {file: deploy.yml, job: deploy, holds: [oidc], holds: [oidc, store]}\n",
            "base: &b {a: 1}\nadmitted:\n  - {<<: *b}\n",
            "admitted:\n  - {date: 2026-02-31}\n",
            "admitted: " + "[" * 3000,
        ],
    )
    def test_unreadable_list_is_a_harness_error(self, tmp_path: Path, raw: str) -> None:
        code, out = _lint(tmp_path, _deploy(), raw=raw)
        assert code == 2, out

    def test_linked_or_undecodable_list_is_a_harness_error(self, tmp_path: Path) -> None:
        root = _write_repo(tmp_path, _deploy())
        (root / "real.yml").write_text(yaml.safe_dump({"admitted": [_row()]}), encoding="utf-8")
        (root / ADMIT_REL).symlink_to(root / "real.yml")
        assert lint.run(root, out=io.StringIO()) == 2
        (root / ADMIT_REL).unlink()
        (root / ADMIT_REL).write_bytes(b"admitted: [\xff]")
        assert lint.run(root, out=io.StringIO()) == 2

    def test_documented_row_is_accepted(self, tmp_path: Path) -> None:
        text = lint.__doc__.split("      admitted:\n", 1)[1].split("  A job that calls", 1)[0]
        raw = "admitted:\n" + "\n".join(line[6:] for line in text.splitlines()) + "\n"
        code, out = _lint(tmp_path, _deploy(["self-hosted", "example-group"]), raw=raw)
        assert code == 0, out

    def test_admission_waives_no_other_rule(self, tmp_path: Path) -> None:
        for name, form, want in (("r4", ROUTE_FORM, "RED R4"), ("r3", PLAIN_FORM, "RED R3"), ("r1", PLAIN_FORM, "RED R1")):
            row = _row(runner=form, holds=["environment", "oidc"])
            code, out = _lint(tmp_path / name, _deploy(form, environment="x"), [row])
            assert code == 1 and want in out and "OWNED-KEYED" not in out, out
        job = _job("self-hosted", permissions=OIDC, strategy={"matrix": {"r": [ROUTE_FORM]}})
        code, out = _lint(tmp_path / "strategy", {"deploy.yml": _wf({"deploy": job}, on="push")}, [_row()])
        assert code == 1 and "RED R1 STRATEGY" in out

    def test_stored_value_name_is_never_printed(self, tmp_path: Path) -> None:
        env = {"X": "${{ secrets.PLANTED_NAME }}"}
        code, out = _lint(tmp_path, _deploy(env=env), [_row(holds=["oidc", "store"])])
        assert code == 0, out
        assert "PLANTED_NAME" not in out


class TestAdmittedCalls:
    def _files(self, uses: str, **with_map: object) -> dict[str, str]:
        job: dict = {"uses": uses, "permissions": OIDC}
        if with_map:
            job["with"] = with_map
        return {"deploy.yml": _wf({"deploy": job}, on="push")}

    def test_call_is_bound_to_its_commit_and_every_input(self, tmp_path: Path) -> None:
        files = self._files(REMOTE_CALL, pool="owned", service="x")
        good = {**_row(calls=REMOTE_CALL, runner=None), "with": {"pool": "owned", "service": "x"}}
        assert _lint(tmp_path / "good", files, [good])[0] == 0
        for name, change in (
            ("sha", {"calls": REMOTE_CALL[:-1] + "b"}),
            ("pool", {"with": {"pool": "other", "service": "x"}}),
            ("service", {"with": {"pool": "owned", "service": "y"}}),
            ("missing", {"with": {"pool": "owned"}}),
        ):
            code, out = _lint(tmp_path / name, files, [{**good, **change}])
            assert code == 1 and "ADMIT-STALE" in out, (name, out)
        no_with = {k: v for k, v in good.items() if k != "with"}
        assert _lint(tmp_path / "no-with", files, [no_with])[0] == 1

    def test_callee_job_that_inherits_oidc_needs_its_own_row(self, tmp_path: Path) -> None:
        files = self._files("./.github/workflows/mid.yml")
        files["mid.yml"] = _wf({"mid": {"uses": LOCAL_CALL}}, on="workflow_call")
        files["callee.yml"] = _wf({"leaf": _job("self-hosted")}, on="workflow_call")
        rows = [_row(calls="./.github/workflows/mid.yml", runner=None)]
        code, out = _lint(tmp_path / "caller-only", files, rows)
        assert code == 1
        assert "OWNED-KEYED mid.yml:mid" in out and "OWNED-KEYED callee.yml:leaf" in out
        rows += [_row(file="mid.yml", job="mid", calls=LOCAL_CALL, runner=None), _row(file="callee.yml", job="leaf")]
        assert _lint(tmp_path / "all", files, rows)[0] == 0

    def test_a_keyed_caller_counts_after_a_keyless_one(self, tmp_path: Path) -> None:
        files = {
            "a.yml": _wf({"a": {"uses": LOCAL_CALL, "permissions": {"contents": "read"}}}),
            "callee.yml": _wf({"leaf": _job("self-hosted")}, on="workflow_call"),
            "z.yml": _wf({"z": {"uses": LOCAL_CALL, "permissions": OIDC}}),
        }
        code, out = _lint(tmp_path, files)
        assert code == 1 and "OWNED-KEYED callee.yml:leaf" in out, out

    def test_callee_that_sets_permissions_inherits_nothing(self, tmp_path: Path) -> None:
        files = self._files(LOCAL_CALL)
        files["callee.yml"] = _wf({"leaf": _job("self-hosted", permissions={"contents": "read"})}, on="workflow_call")
        code, out = _lint(tmp_path, files, [_row(calls=LOCAL_CALL, runner=None)])
        assert code == 0, out

    def test_keyless_caller_passes_nothing_on_and_a_cycle_ends(self, tmp_path: Path) -> None:
        read = {"contents": "read"}
        files = {
            "a.yml": _wf({"a": {"uses": LOCAL_CALL, "permissions": read}}),
            "callee.yml": _wf({"leaf": _job("self-hosted"), "again": {"uses": LOCAL_CALL}}, on="workflow_call"),
        }
        code, out = _lint(tmp_path, files)
        assert code == 0, out


class TestHiddenContent:
    def test_job_ids_yaml_does_not_read_as_text_fail_closed(self, tmp_path: Path) -> None:
        on_twice = "'on': push\non: pull_request_target\njobs: {}\n"
        merge = "on: push\nx: &x {a: 1}\nenv:\n  <<: *x\njobs: {}\n"
        for n, body in enumerate((on_twice, merge)):
            assert _lint(tmp_path / f"top{n}", {"w.yml": body})[0] == 2, body
        for n, jobs in enumerate(("yes: {a}", "null: {a}", "yes: {a}\n  on: {a}", "j: {a}\n  j: {a}")):
            body = "on: push\njobs:\n  " + jobs.replace("{a}", "{runs-on: ubuntu-latest, steps: []}") + "\n"
            code, out = _lint(tmp_path / str(n), {"w.yml": body})
            assert code == 2, out

    def test_deploy_role_text_is_read_anywhere_in_a_keyed_job(self, tmp_path: Path) -> None:
        arn = "arn:aws:iam::000000000000:role/github-actions-deploy"
        for name, job in (
            ("matrix", _job("self-hosted", permissions=OIDC, strategy={"matrix": {"role": [arn]}})),
            ("run", {"runs-on": "self-hosted", "permissions": OIDC, "steps": [{"run": f"assume {arn}"}]}),
        ):
            code, out = _lint(tmp_path / name, {"deploy.yml": _wf({"deploy": job}, on="push")}, [_row()])
            assert code == 1 and "holds deploy-role beyond its admitted row" in out, out
        keyed = _job("self-hosted", permissions=OIDC)
        for name, body in (
            ("wf-env", _wf({"deploy": keyed}, on="push", env={"ROLE": arn})),
            ("wf-input", _wf({"deploy": keyed}, on={"workflow_dispatch": {"inputs": {"role": {"default": arn}}}})),
        ):
            code, out = _lint(tmp_path / name, {"deploy.yml": body}, [_row()])
            assert code == 1 and "holds deploy-role beyond its admitted row" in out, out
        keyless = {"runs-on": "self-hosted", "permissions": {"contents": "read"}, "steps": [{"run": f"echo {arn}"}]}
        assert _lint(tmp_path / "keyless", {"deploy.yml": _wf({"deploy": keyless}, on="push")})[0] == 0

    def test_file_text_cannot_start_a_log_line(self, tmp_path: Path) -> None:
        files = {"w.yml": _wf({"x\n::error::forged": _job("self-hosted", permissions=OIDC)})}
        code, out = _lint(tmp_path, files)
        assert code == 1
        for name, files, want in (
            ("warn", {"w.yml": _wf({"x\n::y": _job("self-hosted")})}, "WARN"),
            ("harness", {"w\n::y.yml": "jobs: ["}, "HARNESS"),
        ):
            more = _lint(tmp_path / name, files)[1]
            assert want in more
            out += more
        assert not any(line.startswith("::") for line in out.splitlines())
        assert lint._plain("RED a##[stop-commands]b\n::c") == "RED a## [stop-commands]b\\n::c"


LIT_TERMS = (
    "github.run_attempt == 1 && github.event_name == 'pull_request' && "
    "github.event.pull_request.head.repo.full_name == github.repository"
)
LIT_FORM = "${{ vars.A8_LAB_RUNNER == 'ci-vm' && " + LIT_TERMS + " && 'ci-vm' || 'ubuntu-latest' }}"
LIT_FORM_1A = LIT_FORM.replace("vars.A8_LAB_RUNNER ", "vars.A8_LAB_RUNNER_1A ")
ATTEMPT = "github.run_attempt == 1"
EVENT = "github.event_name == 'pull_request'"
SAME_REPO = "github.event.pull_request.head.repo.full_name == github.repository"


class TestR1LiteralLabelForm:
    """The variable is compared with a literal label and the same literal is emitted."""

    @pytest.mark.parametrize(
        "runs_on",
        [
            pytest.param(LIT_FORM, id="first-name"),
            pytest.param(LIT_FORM_1A, id="second-name"),
            pytest.param(LIT_FORM.replace("ubuntu-latest", "ubuntu-slim"), id="slim-fallback"),
        ],
    )
    def test_admitted_forms_are_green(self, tmp_path: Path, runs_on: str) -> None:
        body = _wf({"j": _job(runs_on)}, on=["pull_request", "push"], permissions={"contents": "read"})
        rc, out = _run_lint(tmp_path, {"gates.yml": body})
        assert rc == 0, out
        assert "lab-runner-form-lint: GREEN (moved jobs 1," in out

    @pytest.mark.parametrize(
        "runs_on",
        [
            pytest.param(SHORT_FORM, id="first-name"),
            pytest.param(SHORT_FORM_1A, id="second-name"),
            pytest.param(SHORT_FORM.replace("ubuntu-latest", "ubuntu-slim"), id="slim-fallback"),
        ],
    )
    def test_the_short_plain_form_is_retired_and_red(self, tmp_path: Path, runs_on: str) -> None:
        """Its variable's value was itself the runner label. The refusal says so and names the form to use."""
        body = _wf({"j": _job(runs_on)}, on=["pull_request"], permissions={"contents": "read"})
        rc, out = _run_lint(tmp_path, {"gates.yml": body})
        assert rc == 1, out
        assert out.count("RED R1") == 1, out
        assert "the short plain form is retired" in out
        assert "&& '<lab label>' || '<hosted label>' }}" in out

    def test_the_short_plain_form_in_a_with_input_is_red(self) -> None:
        value = SHORT_FORM.replace("'ubuntu-latest'", "''")
        for allow in (True, False):
            ok, detail = lint._valid_pr_form(value, allow_empty_fallback=allow)
            assert not ok and "retired" in detail

    def test_no_printed_form_is_the_short_one(self) -> None:
        assert not hasattr(lint, "PR_FORM_TEXT") and not hasattr(lint, "PR_FORM_RE")
        ok, detail = lint._valid_pr_form("ubuntu-latest-" + "x", allow_empty_fallback=False)
        assert not ok and "&& vars.A8_LAB_RUNNER || '<hosted label>'" not in detail.replace(
            "vars.A8_LAB_RUNNER) && vars.A8_LAB_RUNNER || '<hosted label>'", ""
        )

    def test_literal_form_in_a_with_input_takes_an_empty_fallback(self) -> None:
        value = LIT_FORM.replace("'ubuntu-latest'", "''")
        assert lint._valid_pr_form(value, allow_empty_fallback=True) == (True, "")
        assert not lint._valid_pr_form(value, allow_empty_fallback=False)[0]

    @pytest.mark.parametrize(
        ("value", "want"),
        [
            pytest.param(LIT_FORM.replace("&& 'ci-vm' ||", "&& 'a8-lab' ||"), "is not the label emitted", id="emits-another-label"),
            pytest.param(LIT_FORM.replace("== 'ci-vm' &&", "== 'a8-lab' &&"), "is not the label emitted", id="compares-another-label"),
            pytest.param(LIT_FORM.replace("'ci-vm'", "'a8-lab'"), "outside ['ci-vm']", id="label-outside-the-set"),
            pytest.param(LIT_FORM.replace("== 'ci-vm' &&", "== 'CI-VM' &&"), "is not the label emitted", id="compares-capitals-emits-lower"),
            pytest.param(LIT_FORM.replace("&& 'ci-vm' ||", "&& 'CI-VM' ||"), "is not the label emitted", id="compares-lower-emits-capitals"),
            pytest.param(LIT_FORM.replace("'ci-vm'", "'CI-VM'"), "outside ['ci-vm']", id="label-in-capitals"),
            pytest.param(LIT_FORM.replace("'ci-vm'", "'ubuntu-latest'"), "outside ['ci-vm']", id="hosted-label-as-the-lab-label"),
            pytest.param(LIT_FORM.replace("'ci-vm'", "''"), "outside ['ci-vm']", id="empty-label"),
            pytest.param(LIT_FORM.replace("ubuntu-latest", "self-hosted"), "unknown fallback label", id="unknown-fallback"),
            pytest.param(LIT_FORM.replace("'ubuntu-latest'", "'ci-vm'"), "unknown fallback label", id="lab-label-as-the-fallback"),
        ],
    )
    def test_label_faults_are_named(self, value: str, want: str) -> None:
        ok, detail = lint._valid_pr_form(value, allow_empty_fallback=False)
        assert not ok
        assert want in detail, detail

    @pytest.mark.parametrize(
        "runs_on",
        [
            pytest.param(LIT_FORM.replace("&& 'ci-vm' ||", "&& vars.A8_LAB_RUNNER ||"), id="emits-the-variable"),
            pytest.param(LIT_FORM.replace("vars.A8_LAB_RUNNER == 'ci-vm'", "vars.A8_LAB_RUNNER"), id="variable-not-compared"),
            pytest.param(LIT_FORM.replace("vars.A8_LAB_RUNNER == 'ci-vm'", "vars.A8_LAB_RUNNER != 'ci-vm'"), id="variable-not-equal"),
            pytest.param(LIT_FORM.replace("vars.A8_LAB_RUNNER == 'ci-vm'", "'ci-vm' == vars.A8_LAB_RUNNER"), id="comparison-reversed"),
            pytest.param(LIT_FORM.replace("vars.A8_LAB_RUNNER == 'ci-vm'", "contains(vars.A8_LAB_RUNNER, 'ci-vm')"), id="contains"),
            pytest.param(LIT_FORM.replace(" && " + ATTEMPT, ""), id="no-first-attempt-term"),
            pytest.param(LIT_FORM.replace(" && " + SAME_REPO, ""), id="no-same-repository-term"),
            pytest.param(LIT_FORM.replace(" && " + EVENT, ""), id="no-event-term"),
            pytest.param(LIT_FORM.replace(ATTEMPT + " && " + EVENT, EVENT + " && " + ATTEMPT), id="event-before-attempt"),
            pytest.param(LIT_FORM.replace(EVENT + " && " + SAME_REPO, SAME_REPO + " && " + EVENT), id="same-repository-before-event"),
            pytest.param(
                "${{ " + LIT_TERMS + " && vars.A8_LAB_RUNNER == 'ci-vm' && 'ci-vm' || 'ubuntu-latest' }}",
                id="variable-term-last",
            ),
            pytest.param(LIT_FORM.replace("run_attempt == 1", "run_attempt == 2"), id="second-attempt"),
            pytest.param(LIT_FORM.replace("run_attempt == 1", "run_attempt != 1"), id="not-first-attempt"),
            pytest.param(LIT_FORM.replace("run_attempt == 1", "run_attempt >= 1"), id="any-attempt"),
            pytest.param(LIT_FORM.replace("run_attempt == 1", "run_attempt == 10"), id="attempt-ten"),
            pytest.param(LIT_FORM.replace("run_attempt == 1", "run_attempt == '1'"), id="quoted-attempt"),
            pytest.param(LIT_FORM.replace("full_name == github", "full_name != github"), id="not-same-repository"),
            pytest.param(LIT_FORM.replace("head.repo", "base.repo"), id="base-repository"),
            pytest.param(LIT_FORM.replace("== github.repository", "== github.repository_owner"), id="owner-only"),
            pytest.param(LIT_FORM.replace("== github.repository", "== 'owner/repo'"), id="literal-repository"),
            pytest.param(LIT_FORM.replace("'pull_request'", "'pull_request_target'"), id="pull-request-target"),
            pytest.param(LIT_FORM.replace("'pull_request'", "'push'"), id="push-event"),
            pytest.param(LIT_FORM.replace("'pull_request'", "'merge_group'"), id="merge-group-event"),
            pytest.param(LIT_FORM.replace("'pull_request'", "'workflow_dispatch'"), id="dispatch-event"),
            pytest.param(
                LIT_FORM.replace(EVENT + " && " + SAME_REPO, "(" + EVENT + " && " + SAME_REPO + " || github.event_name == 'push')"),
                id="a-second-event-clause",
            ),
            pytest.param(LIT_FORM.replace(EVENT + " && " + SAME_REPO, "(" + EVENT + " && " + SAME_REPO + ")"), id="clause-in-brackets"),
            pytest.param(LIT_FORM.replace(" && 'ci-vm' ||", " || 'ci-vm' ||"), id="or-before-the-label"),
            pytest.param(LIT_FORM.replace(ATTEMPT + " && ", ATTEMPT + " || "), id="or-after-the-attempt-term"),
            pytest.param(LIT_FORM.replace(" || 'ubuntu-latest'", " || 'ubuntu-latest' || 'ci-vm'"), id="a-second-fallback"),
            pytest.param(LIT_FORM.replace(" || 'ubuntu-latest'", ""), id="no-fallback"),
            pytest.param(LIT_FORM.replace("== 'ci-vm' && ", "== 'ci-vm' && true && "), id="an-extra-term"),
            pytest.param(LIT_FORM.replace(" && github.run", "  && github.run"), id="double-space"),
            pytest.param(LIT_FORM.replace("'ci-vm'", '"ci-vm"'), id="double-quoted-label"),
            pytest.param(LIT_FORM_1A.replace("_1A", "_1B"), id="third-name"),
            pytest.param(LIT_FORM.replace("vars.A8_LAB_RUNNER ", "vars.a8_lab_runner "), id="lower-case-name"),
            pytest.param(LIT_FORM + " && true", id="text-after-the-closing-braces"),
            pytest.param(LIT_FORM + LIT_FORM, id="a-second-expression-joined-after"),
            pytest.param("x" + LIT_FORM, id="text-before-the-opening-braces"),
            pytest.param("${{ true }}" + LIT_FORM, id="a-second-expression-joined-before"),
            pytest.param(ROUTE_FORM + " ", id="trailing-space"),
            pytest.param(" " + ROUTE_FORM, id="leading-space"),
            pytest.param(
                "${{ github.event_name == 'pull_request' && " + SAME_REPO + " && " + ATTEMPT
                + " && vars.A8_LAB_RUNNER || 'ubuntu-latest' }}",
                id="the-withdrawn-longer-plain-form",
            ),
            pytest.param(
                "${{ vars.A8_LAB_RUNNER == 'ci-vm' && " + LIT_TERMS + " && contains(fromJSON('[\"a8-lab\"]'), "
                "vars.A8_LAB_RUNNER) && vars.A8_LAB_RUNNER || 'ubuntu-latest' }}",
                id="terms-on-the-allow-list-form",
            ),
        ],
    )
    def test_any_other_shape_is_red(self, tmp_path: Path, runs_on: str) -> None:
        body = _wf({"j": _job(runs_on)}, on=["pull_request"], permissions={"contents": "read"})
        rc, out = _run_lint(tmp_path, {"gates.yml": body})
        assert rc == 1, out
        assert "RED R1" in out

    def test_keyed_job_on_the_literal_form_is_still_moved_and_reads_r5(self, tmp_path: Path) -> None:
        """A keyed job on the literal form is counted as moved and keyed, and R5 refuses it.
        R3 does not fire: the job is on an admitted pull-request-only form."""
        job = _job(LIT_FORM)
        job["permissions"] = {"id-token": "write", "contents": "read"}
        body = _wf({"j": job}, on=["pull_request", "push"], permissions={"contents": "read"})
        rc, out = _run_lint(tmp_path, {"gates.yml": body})
        assert rc == 1, out
        assert "RED R5 OWNED-KEYED gates.yml:j: a job not provably on a GitHub-hosted runner holds oidc" in out
        assert "RED (0 R1, 0 R3, 0 R4, 1 R5; moved jobs 1, keyed moved jobs 1, owned jobs 1," in out

    def test_refusal_names_the_literal_form_as_preferred(self) -> None:
        ok, detail = lint._valid_pr_form("ubuntu-latest-" + "x", allow_empty_fallback=False)
        assert not ok
        assert "&& '<lab label>' || '<hosted label>' }} (preferred)" in detail

    @pytest.mark.parametrize("name", ["LITERAL_FORM_TEXT", "ALLOW_FORM_TEXT"])
    def test_each_printed_form_filled_in_is_admitted(self, name: str) -> None:
        """A form copied from a refusal and filled in must pass the matcher it came from."""
        text = getattr(lint, name)
        assert text.startswith("${{ ") and text.endswith(" }}"), text
        filled = (
            text.replace("<hosted label>", "ubuntu-latest")
            .replace("<labels>", '["a8-lab"]')
            .replace("<lab label>", "ci-vm")
        )
        assert lint._valid_pr_form(filled, allow_empty_fallback=False) == (True, "ubuntu-latest")

    @pytest.mark.parametrize(
        ("runs_on", "extra"),
        [
            pytest.param(LIT_FORM.replace("vars.A8_LAB_RUNNER == 'ci-vm' && ", ""), {}, id="literal-form-without-its-variable-term"),
            pytest.param("${{ github.event_name == 'pull_request' && 'ci-vm' || 'ubuntu-latest' }}", {}, id="event-only-expression"),
            pytest.param("ci-vm", {}, id="bare-label"),
            pytest.param("CI-VM", {}, id="bare-label-in-capitals"),
            pytest.param(["self-hosted", "ci-vm"], {}, id="label-in-a-list"),
            pytest.param(
                "${{ vars.OTHER_RUNNER == 'ci-vm' && " + LIT_TERMS + " && 'ci-vm' || 'ubuntu-latest' }}",
                {},
                id="another-variable-name",
            ),
            pytest.param("ubuntu-latest", {"with": {"runner": "ci-vm"}}, id="label-in-a-with-input"),
        ],
    )
    def test_a_lab_label_with_no_admitted_variable_warns_and_stays_green(
        self, tmp_path: Path, runs_on: object, extra: dict
    ) -> None:
        """The limit of R1, made visible: R1 finds a route by the variable's name, so
        these are not RED. Each prints one WARN R1 LAB-LABEL line and the exit code is 0."""
        body = _wf({"j": _job(runs_on, **extra)}, on=["pull_request"], permissions={"contents": "read"})
        rc, out = _run_lint(tmp_path, {"gates.yml": body})
        assert rc == 0, out
        assert out.count("WARN R1 LAB-LABEL gates.yml:j") == 1, out
        assert "names lab label 'ci-vm' and no admitted variable" in out
        assert "0 lab-runner job(s)" in out
        assert "warnings 1," in out or "warnings 2," in out

    @pytest.mark.parametrize(
        "runs_on",
        [
            pytest.param(LIT_FORM, id="admitted-literal-form"),
            pytest.param(SHORT_FORM, id="short-form"),
            pytest.param("ubuntu-latest", id="hosted"),
            pytest.param("ci-vm-2", id="longer-label"),
            pytest.param("my-ci-vm", id="label-as-a-suffix"),
            pytest.param("ci_vm", id="other-spelling"),
        ],
    )
    def test_no_lab_label_warning_elsewhere(self, tmp_path: Path, runs_on: str) -> None:
        body = _wf({"j": _job(runs_on)}, on=["pull_request"], permissions={"contents": "read"})
        _, out = _run_lint(tmp_path, {"gates.yml": body})
        assert "LAB-LABEL" not in out, out

    def test_a_refused_literal_form_is_red_and_not_also_warned(self, tmp_path: Path) -> None:
        runs_on = LIT_FORM.replace("run_attempt == 1", "run_attempt == 2")
        body = _wf({"j": _job(runs_on)}, on=["pull_request"], permissions={"contents": "read"})
        rc, out = _run_lint(tmp_path, {"gates.yml": body})
        assert rc == 1 and "RED R1 FORM" in out and "LAB-LABEL" not in out, out
