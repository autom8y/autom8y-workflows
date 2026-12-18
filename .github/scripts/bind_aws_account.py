#!/usr/bin/env python3
"""Refuse to go on unless the AWS account matches the account_sha256 pinned in policy.json.

satellite-ci-reusable.yml runs this in every job that assumes an AWS role, after a sparse
checkout of this file and .github/lock-sources/policy.json at inputs.autom8y_workflows_sha,
and before its configure-aws-credentials step. That step builds the role ARN from
``vars.AWS_ACCOUNT_ID``, and vars resolves to the CALLER repository's (and org's) variables:
a repository variable outranks the org's, so anyone who can write the caller's variables
could point the role assumption, and the job's OIDC token, at another account. The pinned
``account_sha256`` in policy.json (the one pin, also checked by the lock-sources job) is what
binds the account.

Usage (from the job's workspace):
    bind_aws_account.py POLICY_JSON

The account comes from the step's own ``env:`` block, set by the calling workflow file
(a caller cannot set env on a ``uses:`` job):

* BIND_AWS_ACCOUNT_ID: ``${{ vars.AWS_ACCOUNT_ID }}``, never interpolated into ``run:``.

Exit code:
* 0 when the account is set and its sha256 equals the pinned account_sha256;
* 1 when the account is empty, or its hash differs from the pin;
* 2 when the policy file is missing or malformed, or the script cannot run.

Fails closed: any other outcome is non-zero. Output prints neither the account nor any
hash. Python 3.8+ standard library only. No network.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path

ACCOUNT_ENV = "BIND_AWS_ACCOUNT_ID"

EXIT_OK = 0
EXIT_MISMATCH = 1
EXIT_USAGE = 2

EMPTY_MESSAGE = (
    "::error::vars.AWS_ACCOUNT_ID is empty; refusing before any AWS role is assumed"
)
MISMATCH_MESSAGE = (
    "::error::vars.AWS_ACCOUNT_ID does not match the account_sha256 pinned in"
    " autom8y-workflows policy.json; refusing before any AWS role is assumed"
    " (a repository variable outranks the org's)"
)
OK_MESSAGE = "vars.AWS_ACCOUNT_ID matches the account_sha256 pinned in policy.json"

_SHA256_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
_MASK_RE = re.compile(r"\d{12,}")


def say(line: str) -> None:
    print(_MASK_RE.sub("<acct>", line), flush=True)


def pinned_sha256(path: Path) -> str | None:
    """policy.json's account_sha256, or None if the file is missing or malformed."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    pin = data.get("account_sha256") if isinstance(data, dict) else None
    if not isinstance(pin, str) or not _SHA256_RE.fullmatch(pin):
        return None
    return pin


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        say("::error::usage: bind_aws_account.py POLICY_JSON; refusing")
        return EXIT_USAGE
    pin = pinned_sha256(Path(argv[0]))
    if pin is None:
        say("::error::the policy file is missing, or its account_sha256 is not lowercase hex of the right length; refusing")
        return EXIT_USAGE
    account = os.environ.get(ACCOUNT_ENV, "")
    if not account:
        say(EMPTY_MESSAGE)
        return EXIT_MISMATCH
    try:
        digest = hashlib.sha256(account.encode("ascii")).hexdigest()
    except UnicodeEncodeError:
        digest = ""
    if digest != pin:
        say(MISMATCH_MESSAGE)
        return EXIT_MISMATCH
    say(OK_MESSAGE)
    return EXIT_OK


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except SystemExit:
        raise
    except Exception as exc:  # report masked; never let a traceback print the value
        say(f"::error::the account binding could not run: {type(exc).__name__}; refusing")
        sys.exit(EXIT_USAGE)
