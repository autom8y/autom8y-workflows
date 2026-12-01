"""Tests for DESIGN-M6 Phase 2 shared weekly CodeQL reusable workflow
(.github/workflows/security-codeql-weekly.yml).
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "security-codeql-weekly.yml"
CODEQL_PIN = "8aad20d150bbac5944a9f9d289da16a4b0d87c1e"


def _load() -> dict:
    return yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))


def _validate_script() -> str:
    doc = _load()
    step = doc["jobs"]["analyze"]["steps"][0]
    assert step["name"] == "Validate CodeQL inputs"
    return str(step["run"])


def _run_validator(languages: str, queries: str) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LANGUAGES": languages,
        "QUERIES": queries,
    }
    return subprocess.run(
        ["bash", "-c", _validate_script()],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


class TestSecurityCodeqlWeeklyStructure:
    def test_triggers_inputs_and_defaults(self) -> None:
        doc = _load()
        on_block = doc.get("on", doc.get(True))
        assert set(on_block.keys()) == {"workflow_call"}
        inputs = on_block["workflow_call"]["inputs"]
        assert set(inputs.keys()) == {"languages", "queries", "runs_on", "timeout_minutes"}
        assert inputs["languages"]["default"] == "python"
        assert "ruby" not in inputs["languages"]["default"].lower()
        assert inputs["queries"]["default"] == "security-extended"
        assert inputs["runs_on"]["default"] == ""
        assert inputs["timeout_minutes"]["default"] == 30
        assert not (on_block["workflow_call"] or {}).get("secrets")

    def test_job_hardening_runner_and_pins(self) -> None:
        doc = _load()
        assert list(doc["jobs"].keys()) == ["analyze"]
        job = doc["jobs"]["analyze"]
        assert job["runs-on"] == "${{ inputs.runs_on || 'ubuntu-latest' }}"
        assert job["permissions"] == {
            "actions": "read",
            "contents": "read",
            "security-events": "write",
        }
        steps = job["steps"]
        checkout = steps[1]
        assert checkout["uses"].startswith("actions/checkout@")
        assert checkout["with"]["persist-credentials"] is False
        for idx, action in ((2, "init"), (3, "autobuild"), (4, "analyze")):
            assert steps[idx]["uses"] == f"github/codeql-action/{action}@{CODEQL_PIN}"


class TestSecurityCodeqlWeeklyValidator:
    @pytest.mark.parametrize(
        ("languages", "queries"),
        [
            ("python", "security-extended"),
            ("go", "default"),
            ("python,actions", "security-and-quality"),
            ("javascript-typescript", "security-extended"),
        ],
    )
    def test_accepts_valid_inputs(self, languages: str, queries: str) -> None:
        res = _run_validator(languages, queries)
        assert res.returncode == 0, res.stdout + res.stderr

    @pytest.mark.parametrize(
        ("languages", "queries"),
        [
            ("", "security-extended"),
            ("ruby", "security-extended"),
            ("python,ruby", "security-extended"),
            ("python, actions", "security-extended"),
            ("python,", "security-extended"),
            (",python", "security-extended"),
            ("python,,go", "security-extended"),
            ("python,python", "security-extended"),
            ("python\nruby", "security-extended"),
            ("python\n", "security-extended"),
            ("python\n,go", "security-extended"),
            ("python\rgo", "security-extended"),
            ("python;id", "security-extended"),
            ("python", "all"),
            ("python", ""),
            ("python", "default\n::notice::injected"),
        ],
    )
    def test_rejects_invalid_or_disallowed_inputs(self, languages: str, queries: str) -> None:
        res = _run_validator(languages, queries)
        assert res.returncode != 0, f"expected rejection for ({languages!r}, {queries!r})"
        assert "::error::" in res.stdout
        assert "::notice::injected" not in res.stdout
