#!/usr/bin/env python3
"""Fail-closed lab-runner form lint for satellite repositories (H20 / F-A).

Checks every workflow under .github/workflows/ (no network, no credentials, no
GitHub API) and enforces three fail-closed rules on every workflow/job that
references A8_LAB_RUNNER (in any letter case):

R1 (PR-only form and no indirect routing):
  Every runs-on or with: value referencing A8_LAB_RUNNER must be the exact
  PR-only GitHub Actions expression:
      github.event_name == 'pull_request' && vars.A8_LAB_RUNNER || '<fallback>'
  wrapped in standard GitHub Actions expression braces, where <fallback> is a
  known GitHub-hosted Linux label (or '' for a reusable workflow `with:` input
  that falls back to a hosted label when empty).
  The retired plain form (`vars.A8_LAB_RUNNER || '<hosted>'`), JSON-array /
  fromJSON forms, pull_request_target, swapped operators, strategy matrix
  references, and indirect references anywhere else in a workflow (outputs,
  env, steps, etc.) all fail closed (RED R1).

R3 (No identity token on lab off pull_request — CRITIC-F2C F-A):
  Any job referencing A8_LAB_RUNNER whose effective permissions include
  id-token: write (or write-all), in a workflow with any trigger other than
  pull_request (including push, merge_group, schedule, workflow_dispatch,
  workflow_call, pull_request_target, or an unreadable trigger), must use the
  exact PR-only form; otherwise emits RED R3 KEYED-NONPR.

R4 (No deploy keys, stored secrets, or environments on lab-routed jobs):
  A job referencing A8_LAB_RUNNER must never reference APP_ID, APP_PRIVATE_KEY,
  any stored secret (secrets.* other than GITHUB_TOKEN, or job-level secrets:),
  an environment:, or github-actions-deploy (RED R4 KEYED-JOB). Only a
  40-hex-SHA-pinned satellite-ci-reusable.yml caller passing test_runs_on /
  keyless_runs_on may carry its own job-level `secrets:` map (workflow-level
  env and job-level `with:` are still scanned unconditionally).

Usage:
  lab_runner_form_lint.py [--root DIR] [--report]
    exit 0 GREEN, 1 RED, 2 harness error (missing workflows dir or invalid YAML)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import yaml

WF_REL = ".github/workflows"
VAR = "A8_LAB_RUNNER"
VAR_RE = re.compile(re.escape(VAR), re.IGNORECASE)
PR_EVENT = "pull_request"

HOSTED_LABELS = frozenset(
    {
        "ubuntu-latest",
        "ubuntu-slim",
        "ubuntu-24.04",
        "ubuntu-22.04",
        "ubuntu-latest-large",
    }
)

# Constructed without a literal dollar-double-brace sequence so this script can
# be embedded verbatim in a workflow run: heredoc with zero GHA expression parsing.
_OPEN = "$" + "{{"
PR_FORM_RE = re.compile(
    r"\A"
    + re.escape(_OPEN)
    + r" github\.event_name == 'pull_request' && vars\.A8_LAB_RUNNER \|\| '([^'\s]*)' \}\}\Z"
)
RETIRED_FORM_RE = re.compile(
    r"\A" + re.escape(_OPEN) + r" vars\.A8_LAB_RUNNER \|\| '([^'\s]*)' \}\}\Z"
)
PR_FORM_TEXT = (
    f"{_OPEN} github.event_name == 'pull_request' && vars.A8_LAB_RUNNER || '<hosted label>' }}"
)

STORE_RE = re.compile(
    r"(?<![\w.-])secrets\b(?:\s*\.\s*(?P<name>[A-Za-z_][A-Za-z0-9_-]*))?",
    re.IGNORECASE,
)
DEPLOY_ROLE_RE = re.compile(r"github-actions-deploy", re.IGNORECASE)
APP_PAIR_RE = re.compile(r"\b(?:app_id|app_private_key)\b", re.IGNORECASE)
JOB_TOKEN = "GITHUB_TOKEN"

# Only the SHA-pinned shared satellite reusable workflow (whose own unit suite
# proves test / coverage-aggregate / matrix-prep / conformance-gate never touch
# secrets) may pass test_runs_on / keyless_runs_on alongside a caller secrets: map.
PINNED_SATELLITE_REUSABLE_RE = re.compile(
    r"\Aautom8y/autom8y-workflows/\.github/workflows/satellite-ci-reusable\.yml@[0-9a-f]{40}\Z"
)
SATELLITE_RUNNER_INPUTS = frozenset({"test_runs_on", "keyless_runs_on"})


class HarnessError(Exception):
    """Unreadable input: the lint fails closed instead of giving a verdict."""


def _load_yaml(path: Path) -> object:
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise HarnessError(f"cannot read {path.name}: {type(exc).__name__}") from exc


def load_workflows(root: Path) -> dict[str, dict]:
    wf_dir = root / WF_REL
    if not wf_dir.is_dir():
        raise HarnessError(f"no {WF_REL} under {root}")
    out: dict[str, dict] = {}
    for path in sorted([*wf_dir.glob("*.yml"), *wf_dir.glob("*.yaml")]):
        doc = _load_yaml(path)
        if not isinstance(doc, dict):
            raise HarnessError(f"{path.name} is not a YAML mapping")
        out[path.name] = doc
    return out


def _on(doc: dict) -> object:
    # PyYAML (YAML 1.1) parses bare `on:` as boolean True.
    return doc.get("on", doc.get(True))


def _event_names(doc: dict) -> list[str]:
    on = _on(doc)
    if isinstance(on, str):
        return [on]
    if isinstance(on, list):
        return sorted(str(e) for e in on)
    if isinstance(on, dict):
        return sorted(str(k) for k in on)
    return []


def jobs_of(doc: dict, wf_name: str = "<workflow>") -> dict[str, dict]:
    raw = doc.get("jobs")
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise HarnessError(f"{wf_name}: jobs must be a YAML mapping, got {type(raw).__name__}")
    out: dict[str, dict] = {}
    for k, v in raw.items():
        if not isinstance(v, dict):
            raise HarnessError(f"{wf_name}: job {k!r} must be a YAML mapping")
        out[str(k)] = v
    return out


def _names_var(value: object) -> bool:
    return value is not None and bool(VAR_RE.search(json.dumps(value, default=str)))


def _extract_gha_expressions(text: str):
    """Extract GHA expression bodies while respecting single-quoted string literals.

    Prevents truncation when a GHA string literal contains `}}` (e.g.
    `format('{0}', '}}') && secrets.API_KEY`). If an opening delimiter has no
    closing `}}` outside a string literal, yields the remaining tail so callers
    fail closed rather than silently dropping tokens.
    """
    n = len(text)
    i = 0
    while i < n:
        start = text.find(_OPEN, i)
        if start == -1:
            break
        j = start + len(_OPEN)
        in_str = False
        closed = False
        while j < n:
            ch = text[j]
            if in_str:
                if ch == "'":
                    if j + 1 < n and text[j + 1] == "'":
                        j += 2
                        continue
                    in_str = False
                j += 1
                continue
            if ch == "'":
                in_str = True
                j += 1
                continue
            if ch == "}" and j + 1 < n and text[j + 1] == "}":
                yield text[start + len(_OPEN) : j]
                i = j + 2
                closed = True
                break
            j += 1
        if not closed:
            yield text[start + len(_OPEN) :]
            break


def _expressions(node: object, key: str | None = None):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _expressions(v, str(k))
    elif isinstance(node, list):
        for v in node:
            yield from _expressions(v, key)
    elif isinstance(node, str):
        yield from _extract_gha_expressions(node)
        if key == "if":
            yield node


def id_token_write(doc: dict, job: dict) -> bool:
    """True when the job's effective permissions grant id-token: write.

    Explicit `permissions: null` on a job fails closed (returns True).
    """
    if "permissions" in job:
        perms = job["permissions"]
        if perms is None:
            return True
    else:
        perms = doc.get("permissions")
    if perms == "write-all":
        return True
    return isinstance(perms, dict) and str(perms.get("id-token")) == "write"


def _valid_pr_form(value: object, *, allow_empty_fallback: bool) -> tuple[bool, str]:
    if not isinstance(value, str):
        return False, "not a string"
    match = PR_FORM_RE.match(value)
    if match:
        fallback = match.group(1)
        if fallback in HOSTED_LABELS or (allow_empty_fallback and fallback == ""):
            return True, fallback
        return False, f"unknown fallback label {fallback!r}"
    if RETIRED_FORM_RE.match(value):
        return False, "retired plain form sends non-PR events to the lab"
    return False, f"must be {PR_FORM_TEXT}"


def _scan_mapping_for_deploy_role(mapping: object, hits: set[str]) -> None:
    if isinstance(mapping, dict):
        for v in mapping.values():
            if DEPLOY_ROLE_RE.search(str(v)):
                hits.add("deploy-role")


def _job_disallowed_keys(doc: dict, job: dict, with_keys: list[str]) -> list[str]:
    """Disallowed key/secret/deploy markers on a job routed to a lab runner."""
    hits: set[str] = set()
    if job.get("environment") is not None:
        hits.add("environment")
    uses = job.get("uses")
    is_pinned_satellite_caller = (
        isinstance(uses, str)
        and bool(PINNED_SATELLITE_REUSABLE_RE.match(uses))
        and bool(with_keys)
        and set(with_keys).issubset(SATELLITE_RUNNER_INPUTS)
        and "runs-on" not in job
        and "steps" not in job
    )
    if job.get("secrets") is not None and not is_pinned_satellite_caller:
        hits.add("job-secrets")

    # Even for a pinned satellite caller, ONLY job["secrets"] is exempt; workflow-level
    # env and every other job key (including `with:` inputs) are scanned unconditionally.
    job_surface = (
        {k: v for k, v in job.items() if k != "secrets"}
        if is_pinned_satellite_caller
        else job
    )
    surfaces: list[object] = [job_surface]
    if isinstance(doc.get("env"), dict):
        surfaces.append({"env": doc["env"]})

    for surface in surfaces:
        for expr in _expressions(surface):
            for m in STORE_RE.finditer(expr):
                name = m.group("name") or ""
                if name.upper() != JOB_TOKEN:
                    hits.add(f"secrets.{name}" if name else "secrets")
            if APP_PAIR_RE.search(expr):
                hits.add("app-pair")
            if DEPLOY_ROLE_RE.search(expr):
                hits.add("deploy-role")

    # Scan structured env and with: mappings (workflow env, job env/with, step env/with)
    # for literal deploy-role strings while avoiding false positives on step.run scripts.
    _scan_mapping_for_deploy_role(doc.get("env"), hits)
    _scan_mapping_for_deploy_role(job_surface.get("env"), hits)
    _scan_mapping_for_deploy_role(job_surface.get("with"), hits)
    for step in job.get("steps") or []:
        if not isinstance(step, dict):
            continue
        _scan_mapping_for_deploy_role(step.get("env"), hits)
        _scan_mapping_for_deploy_role(step.get("with"), hits)

    return sorted(hits)


def _find_indirect_var_refs(wf: str, doc: dict) -> list[str]:
    """Fail closed when A8_LAB_RUNNER appears outside validated job runs-on / with slots."""
    red: list[str] = []
    for top_k, top_v in sorted(doc.items(), key=lambda kv: str(kv[0])):
        if str(top_k) == "jobs":
            continue
        if _names_var(top_v):
            red.append(
                f"R1 INDIRECT {wf}:{top_k}: references {VAR} outside a job runs-on/with slot"
            )
    for job_id, job in sorted(jobs_of(doc, wf).items()):
        for k, v in sorted(job.items()):
            if k in ("runs-on", "strategy", "with"):
                continue
            if _names_var(v):
                red.append(
                    f"R1 INDIRECT {wf}:{job_id}.{k}: references {VAR} outside runs-on/with"
                )
    return red


def lint_workflows(workflows: dict[str, dict]) -> tuple[list[str], list[str], list[str], int, int]:
    """Return (r1_red, r3_red, r4_red, moved_count, keyed_moved_count)."""
    r1_red: list[str] = []
    r3_red: list[str] = []
    r4_red: list[str] = []
    moved = 0
    keyed_moved = 0

    for wf, doc in sorted(workflows.items()):
        events = _event_names(doc)
        non_pr = [e for e in events if e != PR_EVENT] if events else ["(no trigger read)"]
        r1_red.extend(_find_indirect_var_refs(wf, doc))

        for job_id, job in sorted(jobs_of(doc, wf).items()):
            refs: list[tuple[str, object, bool]] = []
            if _names_var(job.get("runs-on")):
                refs.append(("runs-on", job.get("runs-on"), False))
            if _names_var(job.get("strategy")):
                refs.append(("strategy", job.get("strategy"), False))
            with_map = job.get("with") if isinstance(job.get("with"), dict) else {}
            for key, val in sorted(with_map.items()):
                if _names_var(val):
                    refs.append((f"with.{key}", val, True))
            if not refs:
                continue

            moved += 1
            is_keyed = id_token_write(doc, job)
            if is_keyed:
                keyed_moved += 1

            with_keys = [loc.split(".", 1)[1] for loc, _, _ in refs if loc.startswith("with.")]
            bad_keys = _job_disallowed_keys(doc, job, with_keys)
            if bad_keys:
                r4_red.append(
                    f"R4 KEYED-JOB {wf}:{job_id}: references {VAR} while holding {', '.join(bad_keys)}"
                )

            for loc, val, allow_empty in refs:
                where = f"{wf}:{job_id}" + (f" {loc}" if loc != "runs-on" else "")
                if loc == "strategy":
                    r1_red.append(f"R1 STRATEGY {where}: strategy must not reference {VAR}")
                    if is_keyed and non_pr:
                        r3_red.append(
                            f"R3 KEYED-NONPR {where}: holds id-token: write and runs on "
                            f"{', '.join(non_pr)}; strategy must not reference {VAR}"
                        )
                    continue
                ok, detail = _valid_pr_form(val, allow_empty_fallback=allow_empty)
                if not ok:
                    r1_red.append(f"R1 FORM {where}: {detail}")
                    if is_keyed and non_pr:
                        r3_red.append(
                            f"R3 KEYED-NONPR {where}: holds id-token: write and runs on "
                            f"{', '.join(non_pr)}; a keyed moved job keeps {PR_FORM_TEXT}"
                        )

    return r1_red, r3_red, r4_red, moved, keyed_moved


def run(root: Path, report: bool = False, out=sys.stdout) -> int:
    try:
        workflows = load_workflows(root)
        r1, r3, r4, moved, keyed = lint_workflows(workflows)
    except HarnessError as exc:
        print(f"HARNESS: {exc}", file=out)
        return 2

    if report:
        print(
            f"scanned {len(workflows)} workflow(s) under {root / WF_REL}: "
            f"{moved} lab-runner job(s), {keyed} id-token:write lab-runner job(s)",
            file=out,
        )
    for line in r1 + r3 + r4:
        print(f"RED {line}", file=out)

    summary = f"moved jobs {moved}, keyed moved jobs {keyed}, workflows {len(workflows)}"
    if r1 or r3 or r4:
        print(
            f"lab-runner-form-lint: RED ({len(r1)} R1, {len(r3)} R3, {len(r4)} R4; {summary})",
            file=out,
        )
        return 1
    print(f"lab-runner-form-lint: GREEN ({summary})", file=out)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=".", help="repository root (default: .)")
    ap.add_argument("--report", action="store_true", help="print scan summary")
    args = ap.parse_args(argv)
    return run(Path(args.root), report=args.report)


if __name__ == "__main__":
    sys.exit(main())
