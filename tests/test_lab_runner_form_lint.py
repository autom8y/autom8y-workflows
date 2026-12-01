"""Tests for H20 shared fail-closed lab-runner form lint (scripts/lab_runner_form_lint.py
and .github/workflows/security-lab-runner-lint.yml).
"""

from __future__ import annotations

import importlib.util
import io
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

PR_FORM = "${{ github.event_name == 'pull_request' && vars.A8_LAB_RUNNER || 'ubuntu-latest' }}"
PR_FORM_SLIM = "${{ github.event_name == 'pull_request' && vars.A8_LAB_RUNNER || 'ubuntu-slim' }}"
PR_FORM_EMPTY = "${{ github.event_name == 'pull_request' && vars.A8_LAB_RUNNER || '' }}"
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
    def test_green_on_canonical_pr_only_keyless_and_keyed_jobs(self, tmp_path: Path) -> None:
        rc, out = _run_lint(
            tmp_path,
            {
                "lint.yml": (
                    "on: [pull_request, push]\n"
                    "permissions:\n  contents: read\n"
                    "jobs:\n"
                    f"  a:\n    runs-on: {PR_FORM}\n    steps:\n      - run: echo ok\n"
                    f"  b:\n    runs-on: {PR_FORM_SLIM}\n    steps:\n      - run: echo ok\n"
                ),
                "oidc.yml": (
                    "on:\n  pull_request: {}\n  merge_group: {}\n"
                    "permissions:\n  contents: read\n  id-token: write\n"
                    "jobs:\n"
                    f"  test:\n    runs-on: {PR_FORM}\n    steps:\n"
                    "      - uses: aws-actions/configure-aws-credentials@0123456789abcdef0123456789abcdef01234567\n"
                    "        with:\n          role-to-assume: arn:aws:iam::111122223333:role/github-actions-ci-read\n"
                ),
                "gitleaks.yml": (
                    "on: [pull_request, push]\n"
                    "permissions:\n  contents: read\n  security-events: write\n"
                    "jobs:\n"
                    "  scan:\n"
                    "    uses: autom8y/autom8y-workflows/.github/workflows/security-gitleaks.yml@e6cf296360ff3eed29971ba673dc4b99d12802c4\n"
                    "    with:\n"
                    f"      runs_on: {PR_FORM_EMPTY}\n"
                ),
                "sat.yml": (
                    "on: [pull_request, push, workflow_dispatch]\n"
                    "jobs:\n"
                    "  ci:\n"
                    f"    uses: {PINNED_SAT}\n"
                    "    with:\n"
                    f"      test_runs_on: {PR_FORM}\n"
                    f"      keyless_runs_on: {PR_FORM}\n"
                    "    secrets: inherit\n"
                ),
            },
        )
        assert rc == 0, out
        assert "lab-runner-form-lint: GREEN" in out

    @pytest.mark.parametrize(
        "bad_runs_on",
        [
            PLAIN_FORM,
            "${{ vars.A8_LAB_RUNNER }}",
            "${{ github.event_name == 'pull_request_target' && vars.A8_LAB_RUNNER || 'ubuntu-latest' }}",
            "${{ github.event_name != 'pull_request' && vars.A8_LAB_RUNNER || 'ubuntu-latest' }}",
            "${{ github.event_name == 'pull_request' || vars.A8_LAB_RUNNER || 'ubuntu-latest' }}",
            "${{ fromJSON(vars.A8_LAB_RUNNER) || 'ubuntu-latest' }}",
            "${{ github.event_name == 'pull_request' && vars.A8_LAB_RUNNER || 'custom-hosted' }}",
            "${{ github.event_name == 'pull_request' && vars.A8_LAB_RUNNER || '' }}",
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
                    f'        r: ["{PR_FORM}"]\n'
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
                    f"    runs-on: {PR_FORM}\n"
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
                    f"    runs-on: {PR_FORM}\n"
                    "    steps:\n"
                    "      - env:\n          TOK: ${{ secrets.API_TOKEN }}\n        run: echo x\n"
                ),
                "secrets.API_TOKEN",
            ),
            (
                "environment",
                (
                    "on: pull_request\npermissions:\n  contents: read\njobs:\n  j:\n"
                    f"    runs-on: {PR_FORM}\n"
                    "    environment: production\n"
                    "    steps:\n      - run: echo x\n"
                ),
                "environment",
            ),
            (
                "deploy_role",
                (
                    "on: pull_request\npermissions:\n  id-token: write\njobs:\n  j:\n"
                    f"    runs-on: {PR_FORM}\n"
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
                    f"    with:\n      test_runs_on: {PR_FORM}\n"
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
                    f"    runs-on: {PR_FORM}\n"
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
                    f"      test_runs_on: {PR_FORM}\n"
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
                    f"      test_runs_on: {PR_FORM}\n"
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
                    f"    runs-on: {PR_FORM}\n"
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
                    f"    runs-on: {PR_FORM}\n"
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
