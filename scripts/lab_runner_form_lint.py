#!/usr/bin/env python3
"""Fail-closed lab-runner form lint for satellite repositories (H20 / F-A).

Checks every workflow under .github/workflows/ (no network, no credentials, no
GitHub API). R1, R3 and R4 are fail-closed rules on every workflow/job that
references a route name, A8_LAB_RUNNER, A8_LAB_DOOR or A8_LAB_ALIVE (in any
letter case); R5 reads every job, however it is routed:

R1 (PR-only form and no indirect routing):
  Every runs-on or with: value referencing A8_LAB_RUNNER must be one of these
  exact PR-only GitHub Actions expressions:
      vars.A8_LAB_RUNNER == '<lab label>' && github.run_attempt == 1 && github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository && '<lab label>' || '<fallback>'
      vars.A8_LAB_RUNNER_1A == '<lab label>' && github.run_attempt == 1 && github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository && '<lab label>' || '<fallback>'
      github.event_name == 'pull_request' && contains(fromJSON('<labels>'), vars.A8_LAB_RUNNER) && vars.A8_LAB_RUNNER || '<fallback>'
  each wrapped in standard GitHub Actions expression braces with single spaces
  as shown, where <fallback> is a known GitHub-hosted Linux label (or '' for a
  reusable workflow `with:` input that falls back to a hosted label when empty).
  A8_LAB_RUNNER_1A is the one second variable name, admitted in the
  literal-label form alone; any other name that contains A8_LAB_RUNNER reads
  RED. The two literal-label forms are the preferred ones. The variable is only
  compared with a literal label and the same literal is what the expression
  emits, so the variable turns the route on or off and can never name
  another label. <lab label> is one label in LAB_ROUTE_LABELS (ci-vm), the
  same text in both places. The first-attempt term sends every re-run to
  the fallback, and the same-repository term, inside the one pull_request
  clause, sends a fork's pull request there. The terms come in that order.
  A missing term, another order, another attempt number or comparison, a
  second event clause, pull_request_target, two different labels, or a
  label outside the set reads RED.
  The allow-list form is the weaker one and is kept only for a transition:
  it carries no same-repository or first-attempt term, and the variable's
  value is itself the runner label, within the fixed list.
  Two door texts are admitted too. The door form's pull-request-only cut,
  admitted in any workflow:
      vars.A8_LAB_DOOR == '<lab label>' && vars.A8_LAB_ALIVE == 'yes' && github.run_attempt == 1 && github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository && '<lab label>' || '<fallback>'
  and the door form's full text, admitted only in a workflow file named in
  the script's --door-full-form-files option (below):
      vars.A8_LAB_DOOR == '<lab label>' && vars.A8_LAB_ALIVE == 'yes' && github.run_attempt == 1 && (github.event_name == 'push' || github.event_name == 'schedule' || github.event_name == 'workflow_dispatch' || github.event_name == 'merge_group' || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository)) && '<lab label>' || '<fallback>'
  each wrapped and spaced the same way, with <lab label> and <fallback> as
  above. A8_LAB_DOOR is compared with the lab label and A8_LAB_ALIVE with the
  literal 'yes', so the route opens only when both are set. The cut reaches
  the lab only on a pull_request from this repository. The full text reaches
  it on five events, exactly those, in that order: push, schedule,
  workflow_dispatch, merge_group, and a pull_request from this repository.
  Every other event, a re-run, and a fork's pull request take the fallback.
  A missing term, another order, another attempt number or comparison,
  another alive value, another event or a sixth or missing one,
  pull_request_target, the same-repository term outside the pull_request
  clause, other spacing or brackets (the cut has none around its clause),
  two different labels, a label outside the set, A8_LAB_RUNNER inside
  either, or a door or alive term mixed into an A8_LAB_RUNNER form reads
  RED. A8_LAB_DOOR and A8_LAB_ALIVE are route names like A8_LAB_RUNNER: a
  value that names either is judged here, so one without the other reads
  RED, and any other name that contains either reads RED.
  The lint cannot read which checks a branch requires, so the full text is
  admitted only in the files that --door-full-form-files names. The shared
  reusable workflow security-lab-runner-lint.yml passes no list today, so
  through it the full text is admitted nowhere and only the cut is. A
  later change, with its own review, will wire the option to a caller
  input. Once it is wired, a file is to be named only if it feeds no
  required check and no deploy, and the pull request that names it is to
  show that read; the caller's file would sit in the same pull request as
  the files it names, so the list would be a signal for the reviewer to
  read, not a control. With no list, only the cut is admitted, and the cut
  never needs the list. The list is a workflow file name, or several
  separated by spaces or newlines, each a bare name under .github/workflows
  (letters, digits, _ . - and a .yml or .yaml ending, no slash and no ..),
  matched whole and by letter case. A malformed or repeated entry, or the
  option given more than once, is a harness error. A named file that does
  not exist reads RED R1 NAMED-STALE, so remove the name.
  The short plain form
      github.event_name == 'pull_request' && vars.A8_LAB_RUNNER || '<fallback>'
  is retired and reads RED on either variable name: there the variable's
  value was itself the runner label, so one variable write could name any
  runner.
  GitHub compares text without letter case, so in the literal-label form a
  variable value that differs from the label only in case also selects the
  route. The label emitted is still the literal.
  A limit of R1: it finds a route by the variable's name. A runs-on that
  emits a lab label and names no admitted variable (a bare label, or the
  literal-label form with its variable term removed) is not an R1 RED. It
  prints WARN R1 LAB-LABEL (below), and R5 refuses it when it holds a
  credential.
  What those terms are not. Neither this lint nor the same-repository term
  is the boundary that keeps untrusted code off a self-hosted runner: on
  pull_request the workflow file is read from the pull request itself, so a
  pull request can change runs-on. The term only keeps a fork's code from
  riding an unchanged workflow. The boundary is the runner's own settings:
  which repositories and workflows may use its group, the group's "allow
  public repositories" setting (it matters most on a public repository), and
  approval for workflows from all outside contributors (the default asks
  only first-time contributors). A branch pushed to this repository by an automated
  dependency updater counts as same-repository. The first-attempt term is
  hygiene, not security: every re-run of such a job runs on the hosted
  label, which is billed and may be a different image; the way back to the
  other runner is a new run, not a re-run.
  In the allow-list form, <labels> is a compact JSON array literal
  (no spaces, no escapes) of one or more distinct strings, each in
  LAB_RUNNER_ALLOW (a8-lab, a8-pr), so the variable reaches the lab only when
  it names a listed label.
  The retired plain form (`vars.A8_LAB_RUNNER || '<hosted>'`), any other
  fromJSON form (fromJSON(vars.X) included), a label outside LAB_RUNNER_ALLOW
  or an empty label list, any other letter case, pull_request_target, swapped
  operators or operands, extra clauses, strategy matrix references, and
  indirect references anywhere else in a workflow (outputs, env, steps, etc.)
  all fail closed (RED R1).

R3 (No identity token on lab off pull_request — CRITIC-F2C F-A):
  Any job referencing a route name whose effective permissions include
  id-token: write (or write-all), in a workflow with any trigger other than
  pull_request (including push, merge_group, schedule, workflow_dispatch,
  workflow_call, pull_request_target, or an unreadable trigger), must use the
  exact PR-only form; otherwise emits RED R3 KEYED-NONPR. The door form's
  full text reaches the lab off pull_request, so it is not a PR-only form
  here; its cut is. R3 reads the job's own and its workflow's permissions
  only: an id-token that a called workflow's job inherits from a local
  caller is not read by R3 (R5 reads it), for every form.

R4 (No deploy keys, stored secrets, or environments on lab-routed jobs):
  A job referencing a route name must never reference APP_ID, APP_PRIVATE_KEY,
  any stored secret (secrets.* other than GITHUB_TOKEN, or job-level secrets:),
  an environment:, or github-actions-deploy (RED R4 KEYED-JOB). Only a
  40-hex-SHA-pinned satellite-ci-reusable.yml caller passing test_runs_on /
  keyless_runs_on may carry its own job-level `secrets:` map (workflow-level
  env and job-level `with:` are still scanned unconditionally).

R5 (No credential on a runner that is not provably GitHub-hosted):
  Every job in every workflow is classed HOSTED or OWNED, whatever variable,
  label or group routes it. HOSTED only when its runs-on can reach nothing but
  a GitHub-hosted runner: a label in R5_HOSTED_LABELS; a one-element list, or
  a mapping with only `labels:`, holding one; or a `matrix.<key>` whose every
  value (include entries too) is such a label. A job whose runs-on is
  `inputs.<key>` is OWNED in its own file, since a caller in another
  repository can set it to any label. A reusable caller (`uses:`) is OWNED
  when its local callee runs any OWNED job under the caller's inputs; when it
  calls a remote workflow other than a 40-hex-pinned reusable from this
  repository; or when it passes such a pinned reusable a runner input (a key
  naming runs_on / runs-on / runner, or a value naming a runner variable,
  A8_LAB_DOOR, A8_LAB_ALIVE or self-hosted) that is neither such a label nor
  empty. Everything else is
  OWNED: any other expression (the PR-only form included, since it reaches
  the lab on pull_request), any other label, self-hosted, a runner group, a
  job with neither runs-on nor uses. A read key that differs from its
  canonical name only by case (`Jobs:`, `ID-TOKEN`) is a harness error.
  An OWNED job may hold none of these key classes:
    oidc         id-token: write at job level, or inherited from the workflow
                 level (write-all and an explicit null included), or, for a
                 job that sets none in a called workflow, from a caller in the
                 same repository;
    store        any stored secret other than GITHUB_TOKEN, in the job or in
                 the workflow-level env, or a job-level secrets: map;
    inherit      secrets: inherit (no caller is exempt under R5);
    environment  a job environment:;
    app-pair     APP_ID / APP_PRIVATE_KEY;
    deploy-role  github-actions-deploy in an env or with value, or anywhere in
                 the job or the workflow's own keys when the job holds another
                 class. Another role, or a role name held in a variable, is
                 not recognized.
  Otherwise RED R5 OWNED-KEYED, naming file, job and key classes only, never a
  stored secret's name.
  Admitted jobs: .github/owned-runner-admitted.yml may list reviewed jobs. No
  file means no job is admitted. One row admits one job:
      admitted:
        - file: deploy.yml        # workflow file name
          job: deploy             # job id
          holds: [oidc]           # every key class the job holds, no more
          runner: [self-hosted, example-group]  # the job's exact runs-on value
          owner: example-owner          # the repository's owner
          reviewer: example-reviewer    # who reviewed it; not the owner
          date: 2026-01-31              # the day of that review
  A job that calls another workflow has no runs-on. In place of runner, its row
  gives calls: the exact uses value (a remote one pinned to a 40-hex commit),
  and with: the job's exact with mapping, left out when it has none. A job with
  a matrix cannot be admitted: give the admitted leg its own job.
  A listed job passes R5 only while it matches its row: a class beyond the row
  reads RED R5 OWNED-KEYED; a row that no longer matches its job reads RED R5
  ADMIT-STALE, so remove the row when a job moves back to a hosted runner. R1,
  R3 and R4 still apply. A malformed file is a harness error. Limits: a row
  fixes the runner's text, not the value of a variable or an input default
  behind it; it does not fix the job's triggers or steps, so an admitted job
  that pull requests can start reads the same; a class is not a list of
  contents; and the file records a review without proving one happened. A caller
  that filters on paths must include this file, or removing a row runs no check.
  WARN lines leave the exit code unchanged:
    R5 OWNED-TOKEN  an OWNED job whose job token holds an explicit write scope
                    (write:<scope>), or that sets no permissions at job or
                    workflow level (default-token; not read for a
                    workflow_call-only workflow, whose callers' grant governs);
    R5 OWNED-PRT    an OWNED job in a pull_request_target workflow.
    R1 LAB-LABEL    a job whose runs-on or with: value names a label in
                    LAB_ROUTE_LABELS and no admitted variable, so R1's form
                    check never read it. Read as text: a comment is not a
                    value, but the label inside any expression counts.
                    It is a drift aid, not a control. It does not read a
                    label that reaches runs-on through a matrix value or
                    through a reusable workflow's input default, and a
                    label built at run time (format(), join()) evades it.
                    It reads every job-level with: value, so an input
                    that is not a runner input can warn too.
  Not read here: a remote callee's own jobs, and a runner registered with a
  hosted label name (a server-side invariant: no owned runner carries one).

Usage:
  lab_runner_form_lint.py [--root DIR] [--report] [--door-full-form-files NAMES]
    exit 0 GREEN, 1 RED, 2 harness error (missing workflows dir, invalid YAML,
    a malformed --door-full-form-files entry, or that option given twice)
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
from pathlib import Path

import yaml

WF_REL = ".github/workflows"
VAR = "A8_LAB_RUNNER"
# The door form's two names are route names too: a value naming one is R1's to judge.
DOOR_NAMES = ("A8_LAB_DOOR", "A8_LAB_ALIVE")
DOOR_NAME_RE = re.compile("|".join(map(re.escape, DOOR_NAMES)), re.IGNORECASE)
VAR_RE = re.compile("|".join(map(re.escape, (VAR, *DOOR_NAMES))), re.IGNORECASE)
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
# The short plain form, retired: the variable's value was itself the runner label.
SHORT_FORM_RE = re.compile(
    r"\A"
    + re.escape(_OPEN)
    + r" github\.event_name == 'pull_request' && vars\.A8_LAB_RUNNER(?:_1A)? \|\| '([^'\s]*)' \}\}\Z"
)
# The literal-label form: the variable is compared with a literal and the same
# literal is emitted, so the variable can never name another label. The set of
# labels lives here, not in any variable.
LAB_ROUTE_LABELS = frozenset({"ci-vm"})
LITERAL_FORM_RE = re.compile(
    r"\A"
    + re.escape(_OPEN)
    + r" vars\.A8_LAB_RUNNER(?:_1A)? == '([^'\s]*)'"
    + r" && github\.run_attempt == 1"
    + r" && github\.event_name == 'pull_request'"
    + r" && github\.event\.pull_request\.head\.repo\.full_name == github\.repository"
    + r" && '([^'\s]*)' \|\| '([^'\s]*)' \}\}\Z"
)
RETIRED_FORM_RE = re.compile(
    r"\A" + re.escape(_OPEN) + r" vars\.A8_LAB_RUNNER \|\| '([^'\s]*)' \}\}\Z"
)
LITERAL_FORM_TEXT = (
    _OPEN
    + " vars.A8_LAB_RUNNER == '<lab label>' && github.run_attempt == 1"
    + " && github.event_name == 'pull_request'"
    + " && github.event.pull_request.head.repo.full_name == github.repository"
    + " && '<lab label>' || '<hosted label>' }}"
)
# The door form: the door is compared with a literal lab label, the alive word is
# the literal 'yes', and the same literal is emitted. Each entry is an exact event
# group and whether it is pull-request-only (R3 admits a keyed job only on one);
# one more exact text is one more entry.
_DOOR_TERMS = " && vars.A8_LAB_ALIVE == 'yes' && github.run_attempt == 1 && "
DOOR_EVENT_GROUPS = (
    (
        "(github.event_name == 'push' || github.event_name == 'schedule'"
        " || github.event_name == 'workflow_dispatch' || github.event_name == 'merge_group'"
        " || (github.event_name == 'pull_request'"
        " && github.event.pull_request.head.repo.full_name == github.repository))",
        False,
    ),
    (
        "github.event_name == 'pull_request'"
        " && github.event.pull_request.head.repo.full_name == github.repository",
        True,
    ),
)
DOOR_FORMS = tuple(
    (
        re.compile(
            r"\A"
            + re.escape(_OPEN)
            + r" vars\.A8_LAB_DOOR == '([^'\s]*)'"
            + re.escape(_DOOR_TERMS + events)
            + r" && '([^'\s]*)' \|\| '([^'\s]*)' \}\}\Z"
        ),
        pr_only,
    )
    for events, pr_only in DOOR_EVENT_GROUPS
)
DOOR_TEXTS = tuple(
    _OPEN
    + " vars.A8_LAB_DOOR == '<lab label>'"
    + _DOOR_TERMS
    + events
    + " && '<lab label>' || '<hosted label>' }}"
    for events, _ in DOOR_EVENT_GROUPS
)
# A form that is not pull-request-only is admitted only in a file DOOR_FILES_OPT names.
DOOR_FORM_TEXT = DOOR_TEXTS[0]
DOOR_CUT_TEXT = DOOR_TEXTS[1]
DOOR_FILES_OPT = "--door-full-form-files"
# The allow-list form (autom8y-data#772): the variable reaches the lab only when it
# names a label in this fixed set. The set lives here, not in any variable.
LAB_RUNNER_ALLOW = frozenset({"a8-lab", "a8-pr"})
ALLOW_FORM_RE = re.compile(
    r"\A"
    + re.escape(_OPEN)
    + r" github\.event_name == 'pull_request'"
    + r" && contains\(fromJSON\('([^']*)'\), vars\.A8_LAB_RUNNER\)"
    + r" && vars\.A8_LAB_RUNNER \|\| '([^'\s]*)' \}\}\Z"
)
ALLOW_FORM_TEXT = (
    _OPEN
    + " github.event_name == 'pull_request' && contains(fromJSON('<labels>'), "
    + "vars.A8_LAB_RUNNER) && vars.A8_LAB_RUNNER || '<hosted label>' }}"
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


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses repeated keys and merge keys, which hide content."""

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise yaml.YAMLError("merge key")
            key = self.construct_object(key_node, deep=True)
            try:
                repeated = key in seen
                seen.add(key)
            except TypeError as exc:
                raise yaml.YAMLError("unhashable key") from exc
            if repeated:
                raise yaml.YAMLError("repeated key")
        return super().construct_mapping(node, deep=deep)


def _load_yaml(path: Path) -> object:
    try:
        return yaml.load(path.read_text(encoding="utf-8"), Loader=_StrictLoader)
    except (OSError, yaml.YAMLError, ValueError, RecursionError) as exc:
        raise HarnessError(f"cannot read {path.name}: {type(exc).__name__}") from exc


def _plain(line: str) -> str:
    """Escape control characters and the runner's ##[ form, so file text stays text."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in line).replace("##[", "## [")


def load_workflows(root: Path) -> dict[str, dict]:
    wf_dir = root / WF_REL
    if not wf_dir.is_dir():
        raise HarnessError(f"no {WF_REL} under {root}")
    out: dict[str, dict] = {}
    for path in sorted([*wf_dir.glob("*.yml"), *wf_dir.glob("*.yaml")]):
        doc = _load_yaml(path)
        if not isinstance(doc, dict):
            raise HarnessError(f"{path.name} is not a YAML mapping")
        if "on" in doc and True in doc:
            raise HarnessError(f"{path.name}: sets on twice")  # quoted and bare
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
        if not isinstance(k, str):
            raise HarnessError(f"{wf_name}: job id {k!r} is not read as text; rename it")
        if not isinstance(v, dict):
            raise HarnessError(f"{wf_name}: job {k!r} must be a YAML mapping")
        out[str(k)] = v
    return out


def _names_var(value: object) -> bool:
    return value is not None and bool(VAR_RE.search(json.dumps(value, default=str)))


def _route_name(value: object) -> str:
    """The route name a message names: VAR whenever the value names it, else the door name found."""
    text = json.dumps(value, default=str)
    if re.search(re.escape(VAR), text, re.IGNORECASE):
        return VAR
    found = DOOR_NAME_RE.search(text)
    return found.group(0).upper() if found else VAR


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


def _allow_list_fault(literal: str) -> str | None:
    """Why the allow-list form's JSON literal is refused, or None."""
    try:
        labels = json.loads(literal)
    except (ValueError, RecursionError):
        return "label list is not a JSON array"
    if not isinstance(labels, list) or not labels:
        return "label list must be a non-empty JSON array"
    if not all(isinstance(label, str) for label in labels):
        return "label list must hold strings only"
    if len(set(labels)) != len(labels):
        return "label list repeats a label"
    if json.dumps(labels, separators=(",", ":")) != literal:
        return "label list must be compact JSON with no spaces or escapes"
    outside = sorted(set(labels) - LAB_RUNNER_ALLOW)
    if outside:
        return f"label(s) {', '.join(map(repr, outside))} outside {sorted(LAB_RUNNER_ALLOW)}"
    return None


def _literal_form_fault(compared: str, emitted: str) -> str | None:
    if compared != emitted:
        return f"the label compared {compared!r} is not the label emitted {emitted!r}"
    if compared not in LAB_ROUTE_LABELS:
        return f"label {compared!r} outside {sorted(LAB_ROUTE_LABELS)}"
    return None


def _door_form(value: str) -> tuple[re.Match | None, bool | None]:
    """The match of the door form the value is in, and whether it is pull-request-only."""
    for form_re, pr_only in DOOR_FORMS:
        m = form_re.match(value)
        if m:
            return m, pr_only
    return None, None


def _valid_pr_form(
    value: object, *, allow_empty_fallback: bool, full_door: bool = False
) -> tuple[bool, str]:
    if not isinstance(value, str):
        return False, "not a string"
    fallback = None
    door, pr_only = _door_form(value)
    if door and not pr_only and not full_door:
        return False, (
            f"this file is not named for the door form's full text ({DOOR_FILES_OPT}); "
            f"the door text admitted here is the cut, {DOOR_CUT_TEXT}"
        )
    literal = LITERAL_FORM_RE.match(value) or door
    if literal:
        fault = _literal_form_fault(literal.group(1), literal.group(2))
        if fault:
            return False, fault
        fallback = literal.group(3)
    elif SHORT_FORM_RE.match(value):
        return False, (
            "the short plain form is retired: the variable's value was itself the runner label; "
            f"use {LITERAL_FORM_TEXT}"
        )
    else:
        allow = ALLOW_FORM_RE.match(value)
        fault = _allow_list_fault(allow.group(1)) if allow else None
        if fault:
            return False, fault
        fallback = allow.group(2) if allow else None
    if fallback is not None:
        if fallback in HOSTED_LABELS or (allow_empty_fallback and fallback == ""):
            return True, fallback
        return False, f"unknown fallback label {fallback!r}"
    if RETIRED_FORM_RE.match(value):
        return False, "retired plain form sends non-PR events to the lab"
    if DOOR_NAME_RE.search(value):
        return False, f"must be {DOOR_CUT_TEXT}, or {DOOR_FORM_TEXT} in a file {DOOR_FILES_OPT} names"
    return False, f"must be {LITERAL_FORM_TEXT} (preferred) or {ALLOW_FORM_TEXT}"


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
                f"R1 INDIRECT {wf}:{top_k}: references {_route_name(top_v)} outside a job runs-on/with slot"
            )
    for job_id, job in sorted(jobs_of(doc, wf).items()):
        for k, v in sorted(job.items()):
            if k in ("runs-on", "strategy", "with"):
                continue
            if _names_var(v):
                red.append(
                    f"R1 INDIRECT {wf}:{job_id}.{k}: references {_route_name(v)} outside runs-on/with"
                )
    return red


def lint_workflows(
    workflows: dict[str, dict], door_files: frozenset[str] = frozenset()
) -> tuple[list[str], list[str], list[str], int, int]:
    """Return (r1_red, r3_red, r4_red, moved_count, keyed_moved_count).

    door_files names the files where the door form's full text is admitted."""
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
                    f"R4 KEYED-JOB {wf}:{job_id}: references {_route_name([v for _, v, _ in refs])} "
                    f"while holding {', '.join(bad_keys)}"
                )

            for loc, val, allow_empty in refs:
                where = f"{wf}:{job_id}" + (f" {loc}" if loc != "runs-on" else "")
                name = _route_name(val)
                if loc == "strategy":
                    r1_red.append(f"R1 STRATEGY {where}: strategy must not reference {name}")
                    if is_keyed and non_pr:
                        r3_red.append(
                            f"R3 KEYED-NONPR {where}: holds id-token: write and runs on "
                            f"{', '.join(non_pr)}; strategy must not reference {name}"
                        )
                    continue
                ok, detail = _valid_pr_form(val, allow_empty_fallback=allow_empty, full_door=wf in door_files)
                if not ok:
                    r1_red.append(f"R1 FORM {where}: {detail}")
                    if is_keyed and non_pr:
                        keeps = LITERAL_FORM_TEXT if name == VAR else DOOR_CUT_TEXT
                        r3_red.append(
                            f"R3 KEYED-NONPR {where}: holds id-token: write and runs on "
                            f"{', '.join(non_pr)}; a keyed moved job keeps {keeps}"
                        )
                elif is_keyed and non_pr and _door_form(val)[1] is False:
                    r3_red.append(
                        f"R3 KEYED-NONPR {where}: holds id-token: write and runs on "
                        f"{', '.join(non_pr)}; the door form is not a pull-request-only form"
                    )

    for name in sorted(door_files - set(workflows)):
        r1_red.append(
            f"R1 NAMED-STALE {name}: named for the door form's full text, but there is no such "
            "workflow; remove the name"
        )
    return r1_red, r3_red, r4_red, moved, keyed_moved


# --- R5: no credential on a runner that is not provably GitHub-hosted ---

# GitHub's standard hosted image labels, listed by name (no pattern): a label
# missing here reads as OWNED, which fails closed.
R5_HOSTED_LABELS = HOSTED_LABELS | frozenset(
    {
        "ubuntu-24.04-arm",
        "ubuntu-22.04-arm",
        "windows-latest",
        "windows-2025",
        "windows-2022",
        "windows-11-arm",
        "macos-latest",
        "macos-15",
        "macos-14",
        "macos-13",
        "macos-latest-large",
        "macos-15-large",
        "macos-14-large",
        "macos-13-large",
        "macos-latest-xlarge",
        "macos-15-xlarge",
        "macos-14-xlarge",
        "macos-13-xlarge",
    }
)
_IDENT = r"([A-Za-z_][A-Za-z0-9_-]*)"
MATRIX_REF_RE = re.compile(r"\A" + re.escape(_OPEN) + r"\s*matrix\." + _IDENT + r"\s*\}\}\Z")
INPUT_REF_RE = re.compile(r"\A" + re.escape(_OPEN) + r"\s*inputs\." + _IDENT + r"\s*\}\}\Z")
RUNNER_KEY_RE = re.compile(r"runs[-_]?on|runner", re.IGNORECASE)
RUNNER_HINT_RE = re.compile(r"vars\.\w*runner\w*|self-hosted|" + DOOR_NAME_RE.pattern, re.IGNORECASE)
LOCAL_CALL_PREFIX = "./.github/workflows/"
# A pinned reusable from this repository routes a runner only through inputs whose
# names match RUNNER_KEY_RE (held by this repository's own test); an empty value
# falls back to a hosted label there.
SHARED_REUSABLE_RE = re.compile(
    r"\Aautom8y/autom8y-workflows/\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml@[0-9a-f]{40}\Z"
)
PRT_EVENT = "pull_request_target"
CALL_EVENT = "workflow_call"
_MAX_CALL_DEPTH = 4
_UNSET = object()


def _literal_hosted(value: object) -> bool:
    """A literal runs-on value that can reach only a GitHub-hosted runner."""
    if isinstance(value, str):
        return value in R5_HOSTED_LABELS
    if isinstance(value, list):
        return len(value) == 1 and isinstance(value[0], str) and value[0] in R5_HOSTED_LABELS
    if isinstance(value, dict):
        if set(value) != {"labels"}:
            return False
        labels = value["labels"]
        return isinstance(labels, (str, list)) and _literal_hosted(labels)
    return False


def _matrix_hosted(job: dict, key: str) -> bool:
    strategy = job.get("strategy")
    matrix = strategy.get("matrix") if isinstance(strategy, dict) else None
    if not isinstance(matrix, dict):
        return False
    values: list[object] = []
    if key in matrix:
        base = matrix[key]
        if not isinstance(base, list) or not base:
            return False
        values.extend(base)
    include = matrix.get("include")
    if include is not None:
        if not isinstance(include, list):
            return False
        for entry in include:
            if not isinstance(entry, dict):
                return False
            if key in entry:
                values.append(entry[key])
    return bool(values) and all(_literal_hosted(v) for v in values)


def _declared_inputs(doc: dict) -> dict:
    on = _on(doc)
    call = on.get(CALL_EVENT) if isinstance(on, dict) else None
    inputs = call.get("inputs") if isinstance(call, dict) else None
    return inputs if isinstance(inputs, dict) else {}


def _resolve_input(callee: dict, with_map: dict, key: str) -> object:
    if key in with_map:
        return with_map[key]
    spec = _declared_inputs(callee).get(key)
    if isinstance(spec, dict) and "default" in spec:
        return spec["default"]
    return _UNSET


def _with_map(job: dict) -> dict:
    value = job.get("with")
    return value if isinstance(value, dict) else {}


def _runs_on_hosted(job: dict, resolve_input) -> bool:
    value = job.get("runs-on")
    if _literal_hosted(value):
        return True
    if isinstance(value, str):
        m = MATRIX_REF_RE.match(value)
        if m:
            return _matrix_hosted(job, m.group(1))
        m = INPUT_REF_RE.match(value)
        if m and resolve_input is not None:
            return resolve_input(m.group(1))
    return False


def _job_owned(workflows: dict[str, dict], job: dict, resolve_input, depth: int) -> bool:
    if "runs-on" in job:
        return not _runs_on_hosted(job, resolve_input)
    uses = job.get("uses")
    if not isinstance(uses, str):
        return True
    with_map = _with_map(job)
    if uses.startswith(LOCAL_CALL_PREFIX):
        name = uses[len(LOCAL_CALL_PREFIX):]
        callee = workflows.get(name)
        if callee is None or depth >= _MAX_CALL_DEPTH:
            return True

        def callee_input(key: str) -> bool:
            value = _resolve_input(callee, with_map, key)
            return isinstance(value, str) and value in R5_HOSTED_LABELS

        return any(
            _job_owned(workflows, cjob, callee_input, depth + 1)
            for cjob in jobs_of(callee, name).values()
        )
    if not SHARED_REUSABLE_RE.match(uses):
        return True  # a remote callee whose runners are not read here
    for key, val in with_map.items():
        names_runner = bool(RUNNER_KEY_RE.search(str(key))) or bool(
            RUNNER_HINT_RE.search(json.dumps(val, default=str))
        )
        if names_runner and not (_literal_hosted(val) or val == ""):
            return True
    return False


def _top_job_owned(workflows: dict[str, dict], job: dict) -> bool:
    """Class a job in its own file. An inputs.<key> runs-on is never hosted here:
    a caller in another repository can set it to any label."""
    return _job_owned(workflows, job, None, 0)


_CANON_TOP = ("on", "name", "run-name", "permissions", "env", "defaults", "concurrency", "jobs")
_CANON_JOB = (
    "name", "needs", "if", "runs-on", "uses", "with", "secrets", "permissions", "environment",
    "env", "steps", "strategy", "container", "services", "outputs", "timeout-minutes",
    "continue-on-error", "concurrency", "defaults",
)


def _case_variant(keys: object, canon: tuple[str, ...]) -> str | None:
    for key in keys:
        if isinstance(key, str) and key not in canon and key.lower() in canon:
            return key
    return None


def _check_key_case(workflows: dict[str, dict]) -> None:
    """Fail closed on a read key that differs from its canonical name only by case."""
    for wf, doc in sorted(workflows.items()):
        bad = _case_variant(doc.keys(), _CANON_TOP)
        perm_maps = [doc.get("permissions")]
        for job_id, job in jobs_of(doc, wf).items():
            bad = bad or _case_variant(job.keys(), _CANON_JOB)
            perm_maps.append(job.get("permissions"))
        for perms in perm_maps:
            if isinstance(perms, dict):
                bad = bad or next((k for k in perms if isinstance(k, str) and k != k.lower()), None)
        if bad:
            raise HarnessError(f"{wf}: key {bad!r} differs from its canonical name only by case")


def _inherits_oidc(
    workflows: dict[str, dict], wf: str, job: dict, seen: frozenset[str] = frozenset()
) -> bool:
    """A job that sets no permissions in a called workflow takes its caller's grant."""
    doc = workflows[wf]
    if "permissions" in job or "permissions" in doc or wf in seen:
        return False
    for cwf, cdoc in workflows.items():
        for cjob in jobs_of(cdoc, cwf).values():
            if cjob.get("uses") == LOCAL_CALL_PREFIX + wf and (
                id_token_write(cdoc, cjob) or _inherits_oidc(workflows, cwf, cjob, seen | {wf})
            ):
                return True
    return False


def _strings(node: object):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _strings(k)
            yield from _strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _strings(v)
    elif isinstance(node, str):
        yield node


def _owned_key_classes(workflows: dict[str, dict], wf: str, job: dict) -> list[str]:
    doc = workflows[wf]
    classes: set[str] = set()
    if id_token_write(doc, job) or _inherits_oidc(workflows, wf, job):
        classes.add("oidc")
    if "permissions" not in job and "permissions" in doc and doc["permissions"] is None:
        classes.add("oidc")  # an explicit null at workflow level fails closed
    for hit in _job_disallowed_keys(doc, job, []):
        if hit == "job-secrets":
            inherit = str(job.get("secrets")).strip().lower() == "inherit"
            classes.add("inherit" if inherit else "store")
        elif hit.startswith("secrets"):
            classes.add("store")
        else:
            classes.add(hit)
    wf_env = doc.get("env")
    if wf_env is not None and not isinstance(wf_env, dict):
        # A workflow env given as an expression: scan it whole.
        for expr in _expressions({"env": wf_env}):
            for m in STORE_RE.finditer(expr):
                if (m.group("name") or "").upper() != JOB_TOKEN:
                    classes.add("store")
    shared = {k: v for k, v in doc.items() if k != "jobs"}
    if classes and any(DEPLOY_ROLE_RE.search(t) for t in _strings([job, shared])):
        classes.add("deploy-role")
    return sorted(classes)


def _token_warnings(doc: dict, job: dict) -> list[str]:
    if "permissions" in job:
        perms = job["permissions"]
    elif "permissions" in doc:
        perms = doc["permissions"]
    else:
        return [] if _event_names(doc) == [CALL_EVENT] else ["default-token"]
    if isinstance(perms, dict):
        return sorted(
            f"write:{k}" for k, v in perms.items() if str(v) == "write" and str(k) != "id-token"
        )
    return []


ADMIT_REL = ".github/owned-runner-admitted.yml"
KEY_CLASSES = frozenset({"oidc", "store", "inherit", "environment", "app-pair", "deploy-role"})
_ROW_KEYS = frozenset({"file", "job", "holds", "owner", "reviewer", "date"})
_ROUTE_KEYS = frozenset({"runner", "calls", "with"})
_ROW_FILE_RE = re.compile(r"[A-Za-z0-9_.-]+\.ya?ml")
_ROW_JOB_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_ROW_CALLS_RE = re.compile(r"\./\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml|[^\s@]+@[0-9a-f]{40}")


def _row_fault(row: object) -> str | None:
    """Why a row of the admitted-jobs list is malformed, or None."""
    if not isinstance(row, dict) or not _ROW_KEYS <= set(row) <= _ROW_KEYS | _ROUTE_KEYS:
        return f"needs {', '.join(sorted(_ROW_KEYS))}, and runner or calls, and nothing else"
    if ("runner" in row) == ("calls" in row) or ("with" in row and "calls" not in row):
        return "needs runner, or calls (and with, if any) for a job that calls a workflow"
    for key, form in (("file", _ROW_FILE_RE), ("job", _ROW_JOB_RE), ("calls", _ROW_CALLS_RE)):
        if key in row and not (isinstance(row[key], str) and form.fullmatch(row[key])):
            return f"{key} is not in the expected form"
    if "runner" in row and not row["runner"]:
        return "runner is empty"
    for key in ("owner", "reviewer"):
        if not isinstance(row[key], str) or not row[key].strip():
            return f"{key} must be non-empty text"
    if row["owner"].strip().casefold() == row["reviewer"].strip().casefold():
        return "owner and reviewer must differ"
    if type(row["date"]) is not datetime.date:
        return "date must be a bare YYYY-MM-DD"
    holds = row["holds"]
    if not isinstance(holds, list) or not holds or not all(
        isinstance(h, str) and h in KEY_CLASSES for h in holds
    ):
        return f"holds must list key classes, from {', '.join(sorted(KEY_CLASSES))}"
    return None


def load_admitted(root: Path) -> dict[tuple[str, str], dict]:
    """Map (workflow file, job id) to its row. Fails closed on any fault."""
    path = root / ADMIT_REL
    if path.is_symlink():
        raise HarnessError(f"{path.name}: must be a regular file, not a link")
    if not path.exists():
        return {}
    doc = _load_yaml(path)
    if not isinstance(doc, dict) or set(doc) != {"admitted"} or not isinstance(doc["admitted"], list):
        raise HarnessError(f"{path.name}: must hold one key, admitted, with a list of rows")
    out: dict[tuple[str, str], dict] = {}
    for n, row in enumerate(doc["admitted"], 1):
        fault = _row_fault(row)
        if fault is None and (row["file"], row["job"]) in out:
            fault = "repeats an earlier row's file and job"
        if fault:
            raise HarnessError(f"{path.name} row {n}: {fault}")
        out[(row["file"], row["job"])] = row
    return out


def parse_door_files(text: str) -> frozenset[str]:
    """The workflow file names in the caller's list. Fails closed on any malformed entry."""
    names = text.split()
    for name in names:
        if not _ROW_FILE_RE.fullmatch(name) or ".." in name:
            raise HarnessError(f"{DOOR_FILES_OPT}: {name!r} is not a bare workflow file name")
    if len(set(names)) != len(names):
        raise HarnessError(f"{DOOR_FILES_OPT}: repeats a name")
    return frozenset(names)


def _job_route(job: dict) -> dict:
    """The route fields a row must carry to match this job."""
    if "runs-on" in job:
        return {"runner": job["runs-on"]}
    return {"calls": job.get("uses"), **({"with": job["with"]} if "with" in job else {})}


def _has_matrix(job: dict) -> bool:
    strategy = job.get("strategy")
    return strategy is not None and not (isinstance(strategy, dict) and "matrix" not in strategy)


def lint_admitted(
    workflows: dict[str, dict], admitted: dict[tuple[str, str], dict]
) -> tuple[list[str], list[str]]:
    """Return (stale_red, admitted_lines) for the rows of the admitted-jobs list."""
    red: list[str] = []
    lines: list[str] = []
    for (wf, job_id), row in sorted(admitted.items()):
        job = jobs_of(workflows[wf], wf).get(job_id) if wf in workflows else None
        stale = None
        if job is None:
            stale = "no such job; remove the row"
        elif not _top_job_owned(workflows, job):
            stale = "the job is GitHub-hosted; remove the row"
        elif _has_matrix(job):
            stale = "a job with a matrix cannot be admitted; give the admitted leg its own job"
        elif _job_route(job) != {k: row[k] for k in _ROUTE_KEYS if k in row}:
            stale = "the job's runner, called workflow or inputs differ from the row; review it again"
        else:
            held = set(_owned_key_classes(workflows, wf, job))
            unheld = set(row["holds"]) - held
            if unheld:
                stale = f"the job does not hold {', '.join(sorted(unheld))}"
            elif held == set(row["holds"]):
                lines.append(f"R5 {wf}:{job_id}: holds {', '.join(sorted(held))}")
        if stale:
            red.append(f"R5 ADMIT-STALE {wf}:{job_id}: {stale}")
    return red, lines


_LAB_LABEL_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:" + "|".join(re.escape(x) for x in sorted(LAB_ROUTE_LABELS)) + r")(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)


def lint_lab_label(workflows: dict[str, dict]) -> list[str]:
    """WARN lines for a runs-on or with: value that names a lab label and no admitted variable.

    A value that names the variable is R1's to judge and is skipped here.
    """
    warn: list[str] = []
    for wf, doc in sorted(workflows.items()):
        for job_id, job in sorted(jobs_of(doc, wf).items()):
            values: list[tuple[str, object]] = [("runs-on", job.get("runs-on"))]
            with_map = job.get("with") if isinstance(job.get("with"), dict) else {}
            values += [(f"with.{key}", val) for key, val in sorted(with_map.items(), key=lambda kv: str(kv[0]))]
            for loc, val in values:
                if val is None or _names_var(val):
                    continue
                found = _LAB_LABEL_RE.search(json.dumps(val, default=str))
                if found:
                    where = f"{wf}:{job_id}" + (f" {loc}" if loc != "runs-on" else "")
                    warn.append(
                        f"R1 LAB-LABEL {where}: names lab label {found.group(0).lower()!r} "
                        f"and no admitted variable; R1 did not read its form"
                    )
    return warn


def lint_owned(
    workflows: dict[str, dict], admitted: dict[tuple[str, str], dict] | None = None
) -> tuple[list[str], list[str], int]:
    """Return (r5_red, r5_warn, owned_count)."""
    _check_key_case(workflows)
    admitted = admitted or {}
    red: list[str] = []
    warn: list[str] = []
    owned = 0
    for wf, doc in sorted(workflows.items()):
        prt = PRT_EVENT in _event_names(doc)
        for job_id, job in sorted(jobs_of(doc, wf).items()):
            if not _top_job_owned(workflows, job):
                continue
            owned += 1
            row = admitted.get((wf, job_id))
            listed = row["holds"] if row else []
            classes = [c for c in _owned_key_classes(workflows, wf, job) if c not in listed]
            if classes:
                red.append(
                    f"R5 OWNED-KEYED {wf}:{job_id}: a job not provably on a GitHub-hosted "
                    f"runner holds {', '.join(classes)}" + (" beyond its admitted row" if row else "")
                )
            token = _token_warnings(doc, job)
            if token:
                warn.append(f"R5 OWNED-TOKEN {wf}:{job_id}: {', '.join(token)}")
            if prt:
                warn.append(f"R5 OWNED-PRT {wf}:{job_id}: pull_request_target on a job not provably hosted")
    return red, warn, owned


def run(root: Path, report: bool = False, out=sys.stdout, door_files: str = "") -> int:
    try:
        named = parse_door_files(door_files)
        workflows = load_workflows(root)
        r1, r3, r4, moved, keyed = lint_workflows(workflows, named)
        admitted = load_admitted(root)
        r5, warns, owned = lint_owned(workflows, admitted)
        warns = lint_lab_label(workflows) + warns
        stale, admitted_lines = lint_admitted(workflows, admitted)
        r5 += stale
    except HarnessError as exc:
        print(_plain(f"HARNESS: {exc}"), file=out)
        return 2

    if report:
        print(
            f"scanned {len(workflows)} workflow(s) under {root / WF_REL}: "
            f"{moved} lab-runner job(s), {keyed} id-token:write lab-runner job(s), "
            f"{owned} job(s) not provably hosted",
            file=out,
        )
    for line in r1 + r3 + r4 + r5:
        print(_plain(f"RED {line}"), file=out)
    for line in admitted_lines:
        print(_plain(f"ADMITTED {line}"), file=out)
    for line in warns:
        print(_plain(f"WARN {line}"), file=out)

    summary = (
        f"moved jobs {moved}, keyed moved jobs {keyed}, owned jobs {owned}, "
        f"admitted jobs {len(admitted_lines)}, warnings {len(warns)}, workflows {len(workflows)}"
    )
    if r1 or r3 or r4 or r5:
        print(
            f"lab-runner-form-lint: RED ({len(r1)} R1, {len(r3)} R3, {len(r4)} R4, "
            f"{len(r5)} R5; {summary})",
            file=out,
        )
        return 1
    print(f"lab-runner-form-lint: GREEN ({summary})", file=out)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=".", help="repository root (default: .)")
    ap.add_argument("--report", action="store_true", help="print scan summary")
    ap.add_argument(
        DOOR_FILES_OPT,
        action="append",
        default=[],
        help="workflow file names, separated by spaces or newlines, where the door form's full text is admitted",
    )
    args = ap.parse_args(argv)
    if len(args.door_full_form_files) > 1:
        print(_plain(f"HARNESS: {DOOR_FILES_OPT}: given more than once"), file=sys.stdout)
        return 2
    door_files = args.door_full_form_files[0] if args.door_full_form_files else ""
    return run(Path(args.root), report=args.report, door_files=door_files)


if __name__ == "__main__":
    sys.exit(main())
