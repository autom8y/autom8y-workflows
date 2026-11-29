"""Tests for the D1 vendor-pin steps of satellite-ci-reusable.yml (the pinned mysql_scanner).

Standard library only, offline. Runs under either runner:

    python3 -B -S -m unittest -v tests.test_d1_vendor_pin
    python -m pytest tests/test_d1_vendor_pin.py

The D1 owner's ruling (2026-11-29) makes the test job's D1 steps choose the mysql_scanner
platform by runner architecture. One step, "Select pinned mysql_scanner platform", maps
runner.os/runner.arch to exactly one row, and the directory, the cache key, the S3 object path
and the cache-poison guard's expected sha256 all read that row:

    Linux/X64   -> linux_amd64, 082d998e...730e31 (today's pin; every rendered string unchanged)
    Linux/ARM64 -> linux_arm64, d51b2214...69ea7e (gunzipped sha256 of DuckDB's v1.4.4 file)
    anything else -> ::error:: and exit 1, before any fetch

Static wiring is read line by line, with no YAML library, as in test_check_lock_sources's
wiring twin. Behavior is checked by running each step's own run block under bash with the step
env set as GitHub would. `aws` and the caller's fetch script are stubs that record what they
were given, and `sha256sum` is a stub that prints a set digest, so a file can stand in for
"the amd64 bytes" without holding them. Nothing here makes a network or AWS call.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "satellite-ci-reusable.yml"

GATE = "hashFiles('scripts/ci_fetch_pinned_mysql_scanner.sh') != ''"
CACHE_MISS = "steps.cache-mysql-scanner.outputs.cache-hit != 'true'"

AMD64_SHA256 = "082d998e0cf2ddebf6a59cb1fb180b307ff4556c355b8da5afe483809b730e31"
ARM64_SHA256 = "d51b22141ce104672309836de3cd9eb3628c2c73f7348d3284dbaea38769ea7e"

# What the steps rendered on hosted amd64 before the per-platform change (main d8c0b42d0902).
TODAY_DIR_SUFFIX = "/duckdb-extensions/v1.4.4/linux_amd64"
TODAY_CACHE_KEY = "duckdb-mysql-scanner-Linux-linux_amd64-v1.4.4-sha256-082d998e0cf2ddeb"
TODAY_OBJECT = "s3://autom8y-terraform/duckdb-extensions/v1.4.4/linux_amd64/mysql_scanner.duckdb_extension.gz"
TODAY_EXPECTED = AMD64_SHA256

ROWS = {
    ("Linux", "X64"): ("linux_amd64", AMD64_SHA256),
    ("Linux", "ARM64"): ("linux_arm64", ARM64_SHA256),
}
REFUSED_HOSTS = (
    ("macOS", "ARM64"),
    ("macOS", "X64"),
    ("Linux", "ARM"),
    ("Linux", "X86"),
    ("Windows", "X64"),
    ("Windows", "ARM64"),
    ("", ""),
)

SELECT = "      - name: Select pinned mysql_scanner platform (D1 vendor-pin)"
RESOLVE = "      - name: Resolve DUCKDB_EXTENSION_DIRECTORY (D1 vendor-pin)"
CACHE = "      - name: Cache pinned mysql_scanner binary (D1 vendor-pin)"
FETCH = "      - name: Fetch pinned mysql_scanner on cache miss (D1 vendor-pin)"
GUARD = "      - name: Assert pinned mysql_scanner sha256 (D1 vendor-pin)"
D1_STEPS = (SELECT, RESOLVE, CACHE, FETCH, GUARD)

CACHE_KEY_TEMPLATE = (
    "duckdb-mysql-scanner-${{ runner.os }}-${{ steps.d1-platform.outputs.platform }}"
    "-v1.4.4-sha256-${{ steps.d1-platform.outputs.sha16 }}"
)
PLATFORM_OUT = "${{ steps.d1-platform.outputs.platform }}"
SHA256_OUT = "${{ steps.d1-platform.outputs.sha256 }}"

_HEX64 = re.compile(r"[0-9a-f]{64}")
_JOB_RE = re.compile(r"  [A-Za-z0-9_-]+:")

STUB_AWS = """#!/usr/bin/env bash
# Records its argv, one per line, and prints a fake presigned URL (or nothing).
printf '%s\\n' "$@" > "${D1_TEST_DIR}/aws.argv"
if [ "${D1_TEST_PRESIGN_EMPTY:-}" = "1" ]; then exit 0; fi
echo "https://presign.invalid/d1-test-object"
"""
STUB_SHA256SUM = """#!/usr/bin/env bash
# Prints the digest the test set, in sha256sum's own form.
echo "${D1_TEST_DIGEST}  $1"
"""
STUB_FETCH_SCRIPT = """#!/usr/bin/env bash
# Stands in for the caller-owned scripts/ci_fetch_pinned_mysql_scanner.sh.
{
  echo "url=${MYSQL_SCANNER_FETCH_URL-<unset>}"
  echo "sha256=${MYSQL_SCANNER_SHA256-<unset>}"
  echo "dir=${DUCKDB_EXTENSION_DIRECTORY-<unset>}"
} > "${D1_TEST_DIR}/script.seen"
"""


# --- Line-based workflow reading ------------------------------------------------------------


def _lines() -> list[str]:
    return WORKFLOW.read_text(encoding="utf-8").splitlines()


def _job_lines(name: str) -> list[str]:
    lines = _lines()
    jobs = lines.index("jobs:")
    start = lines.index(f"  {name}:", jobs)
    end = next((i for i in range(start + 1, len(lines)) if _JOB_RE.fullmatch(lines[i])), len(lines))
    return lines[start:end]


def _steps(job: list[str]) -> list[list[str]]:
    starts = [i for i, line in enumerate(job) if line.startswith("      - ")]
    return [job[s:e] for s, e in zip(starts, starts[1:] + [len(job)])]


def _test_steps() -> list[list[str]]:
    return _steps(_job_lines("test"))


def _step(name: str) -> list[str]:
    matches = [s for s in _test_steps() if s[0] == name]
    if len(matches) != 1:
        raise AssertionError(f"expected one step {name!r} in the test job, found {len(matches)}")
    return matches[0]


def _field(step: list[str], key: str) -> str:
    prefix = f"{key}: "
    matches = [line.strip()[len(prefix):] for line in step if line.strip().startswith(prefix)]
    if len(matches) != 1:
        raise AssertionError(f"expected one {key!r} in {step[0].strip()}, found {matches}")
    return matches[0]


def _env(step: list[str]) -> dict[str, str]:
    if "        env:" not in step:
        return {}
    env: dict[str, str] = {}
    for line in step[step.index("        env:") + 1:]:
        if not line.startswith("          "):
            break
        key, _, value = line.strip().partition(": ")
        env[key] = value
    return env


def _run_block(step: list[str]) -> str:
    start = step.index("        run: |") + 1
    body = []
    for line in step[start:]:
        if line.strip() and not line.startswith("          "):
            break
        body.append(line[10:])
    return "\n".join(body).rstrip("\n") + "\n"


def _code_lines(block: str) -> list[str]:
    return [line for line in block.splitlines() if line.strip() and not line.strip().startswith("#")]


def _render(template: str, ctx: dict[str, str]) -> str:
    out = template
    for expr, value in ctx.items():
        out = out.replace("${{ " + expr + " }}", value)
    if "${{" in out:
        raise AssertionError(f"unrendered expression left in {out!r}")
    return out


# --- Running a step's run block -------------------------------------------------------------


class _Sandbox:
    """A temporary folder with stub aws and sha256sum first on PATH and a stub caller script."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="d1-vendor-pin-")
        self.root = Path(self._tmp.name)
        self.bin = self.root / "bin"
        self.work = self.root / "work"
        self.runner_temp = self.root / "runner-temp"
        for folder in (self.bin, self.work / "scripts", self.runner_temp):
            folder.mkdir(parents=True)
        for path, text in (
            (self.bin / "aws", STUB_AWS),
            (self.bin / "sha256sum", STUB_SHA256SUM),
            (self.work / "scripts" / "ci_fetch_pinned_mysql_scanner.sh", STUB_FETCH_SCRIPT),
        ):
            path.write_text(text, encoding="utf-8")
            path.chmod(0o755)

    def close(self) -> None:
        self._tmp.cleanup()

    def run(self, step_name: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        script = self.root / "step.sh"
        script.write_text(_run_block(_step(step_name)), encoding="utf-8")
        full_env = {
            "PATH": f"{self.bin}{os.pathsep}{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(self.root),
            "LC_ALL": "C",
            "RUNNER_TEMP": str(self.runner_temp),
            "GITHUB_OUTPUT": str(self.root / "github_output"),
            "GITHUB_ENV": str(self.root / "github_env"),
            "D1_TEST_DIR": str(self.root),
            **env,
        }
        # GitHub's default shell for a run step on Linux and macOS: bash -e {0}.
        return subprocess.run(
            ["bash", "-e", str(script)],
            cwd=self.work,
            env=full_env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def kv(self, name: str) -> dict[str, str]:
        path = self.root / name
        if not path.exists():
            return {}
        pairs = [line.partition("=") for line in path.read_text(encoding="utf-8").splitlines() if line]
        return {k: v for k, _, v in pairs}

    def read(self, name: str) -> str | None:
        path = self.root / name
        return path.read_text(encoding="utf-8") if path.exists() else None

    def place_binary(self, platform: str) -> str:
        folder = self.runner_temp / "duckdb-extensions" / "v1.4.4" / platform
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "mysql_scanner.duckdb_extension").write_bytes(b"stand-in; its digest is set by the stub")
        return str(folder)


class _SandboxCase(unittest.TestCase):
    def setUp(self) -> None:
        self.box = _Sandbox()
        self.addCleanup(self.box.close)

    def select(self, runner_os: str, runner_arch: str) -> subprocess.CompletedProcess[str]:
        # A fresh GITHUB_OUTPUT per call, so one host's outputs never leak into the next check.
        (self.box.root / "github_output").unlink(missing_ok=True)
        return self.box.run(SELECT, {"D1_RUNNER_OS": runner_os, "D1_RUNNER_ARCH": runner_arch})

    def pipeline(self, runner_os: str, runner_arch: str) -> dict[str, str]:
        """Select, resolve, render the cache key, fetch (miss) and guard, as one runner would."""
        selected = self.select(runner_os, runner_arch)
        self.assertEqual(selected.returncode, 0, selected.stdout + selected.stderr)
        out = self.box.kv("github_output")
        resolved = self.box.run(RESOLVE, {"D1_PLATFORM": out["platform"]})
        self.assertEqual(resolved.returncode, 0, resolved.stdout + resolved.stderr)
        directory = self.box.kv("github_env")["DUCKDB_EXTENSION_DIRECTORY"]
        key = _render(
            _field(_step(CACHE), "key"),
            {
                "runner.os": runner_os,
                "steps.d1-platform.outputs.platform": out["platform"],
                "steps.d1-platform.outputs.sha16": out["sha16"],
            },
        )
        fetched = self.box.run(
            FETCH,
            {
                "D1_PLATFORM": out["platform"],
                "DUCKDB_EXTENSION_DIRECTORY": directory,
            },
        )
        self.assertEqual(fetched.returncode, 0, fetched.stdout + fetched.stderr)
        argv = (self.box.read("aws.argv") or "").splitlines()
        seen = self.box.kv("script.seen")
        self.box.place_binary(out["platform"])
        guarded = self.box.run(
            GUARD,
            {
                "D1_PLATFORM": out["platform"],
                "D1_EXPECTED_SHA256": out["sha256"],
                "DUCKDB_EXTENSION_DIRECTORY": directory,
                "D1_TEST_DIGEST": out["sha256"],
            },
        )
        self.assertEqual(guarded.returncode, 0, guarded.stdout + guarded.stderr)
        verified = re.search(r"sha256 verified \(([0-9a-f]+)\)", guarded.stdout)
        self.assertIsNotNone(verified, guarded.stdout)
        return {
            "platform": out["platform"],
            "directory": directory,
            "cache_key": key,
            "object": argv[2] if len(argv) > 2 else "",
            "aws_argv": " ".join(argv),
            "script_sha256": seen.get("sha256", ""),
            "expected": verified.group(1) if verified else "",
        }

    def guard(self, platform: str, expected: str, digest: str, directory_platform: str | None = None) -> subprocess.CompletedProcess[str]:
        directory = self.box.place_binary(directory_platform or platform)
        return self.box.run(
            GUARD,
            {
                "D1_PLATFORM": platform,
                "D1_EXPECTED_SHA256": expected,
                "DUCKDB_EXTENSION_DIRECTORY": directory,
                "D1_TEST_DIGEST": digest,
            },
        )


# --- Static wiring ------------------------------------------------------------------------


class D1StepWiring(unittest.TestCase):
    """The five D1 steps, their gates, and where each value comes from."""

    def test_five_d1_steps_in_order_with_the_select_step_first(self) -> None:
        names = [s[0] for s in _test_steps() if s[0].endswith("(D1 vendor-pin)")]
        self.assertEqual(names, list(D1_STEPS))
        all_names = [s[0] for s in _test_steps()]
        first = all_names.index(SELECT)
        self.assertEqual(all_names[first:first + len(D1_STEPS)], list(D1_STEPS), "D1 steps must be consecutive")
        self.assertEqual(_field(_step(SELECT), "id"), "d1-platform")

    def test_every_d1_step_carries_the_self_gate(self) -> None:
        for name in (SELECT, RESOLVE, CACHE, GUARD):
            with self.subTest(step=name.strip()):
                self.assertEqual(_field(_step(name), "if"), GATE)
        self.assertEqual(_field(_step(FETCH), "if"), f"{GATE} && {CACHE_MISS}")

    def test_no_d1_step_runs_past_a_failure(self) -> None:
        # A refused host fails the select step; with no always(), !cancelled(), failure() or
        # continue-on-error, GitHub then skips every later step, so nothing is fetched.
        for name in D1_STEPS:
            with self.subTest(step=name.strip()):
                text = "\n".join(_step(name))
                for word in ("always()", "cancelled()", "failure()", "continue-on-error"):
                    self.assertNotIn(word, text)

    def test_select_reads_os_and_arch_through_env_only(self) -> None:
        self.assertEqual(
            _env(_step(SELECT)),
            {"D1_RUNNER_OS": "${{ runner.os }}", "D1_RUNNER_ARCH": "${{ runner.arch }}"},
        )

    def test_no_expression_inside_any_d1_run_block(self) -> None:
        for name in (SELECT, RESOLVE, FETCH, GUARD):
            with self.subTest(step=name.strip()):
                self.assertNotIn("${{", _run_block(_step(name)))

    def test_select_has_exactly_two_rows_and_a_fail_closed_default(self) -> None:
        block = _run_block(_step(SELECT))
        labels = re.findall(r"^  (\S+)\)$", block, flags=re.MULTILINE)
        self.assertEqual(labels, ["Linux/X64", "Linux/ARM64", "*"])
        default = block.split("\n  *)\n", 1)[1].split(";;", 1)[0]
        self.assertIn("::error::", default)
        self.assertIn("exit 1", default)

    def test_later_steps_read_the_selected_row(self) -> None:
        # The fetch step gets the platform only; the selected sha goes to the guard alone.
        self.assertEqual(_env(_step(RESOLVE)), {"D1_PLATFORM": PLATFORM_OUT})
        self.assertEqual(_env(_step(FETCH)), {"D1_PLATFORM": PLATFORM_OUT})
        self.assertEqual(_env(_step(GUARD)), {"D1_PLATFORM": PLATFORM_OUT, "D1_EXPECTED_SHA256": SHA256_OUT})

    def test_cache_key_template_and_no_restore_keys(self) -> None:
        step = _step(CACHE)
        self.assertEqual(_field(step, "key"), CACHE_KEY_TEMPLATE)
        self.assertEqual(_field(step, "path"), "${{ env.DUCKDB_EXTENSION_DIRECTORY }}")
        self.assertFalse(any("restore-keys" in line for line in step))

    def test_guard_asserts_the_selected_sha_not_a_literal(self) -> None:
        block = _run_block(_step(GUARD))
        self.assertIn('EXPECTED="${D1_EXPECTED_SHA256:?', block)
        self.assertEqual(_HEX64.findall(block), [])
        self.assertNotIn("cache-hit", _field(_step(GUARD), "if"), "the guard must run on HIT and MISS")

    def test_fetch_object_path_comes_only_from_the_row_and_the_url_is_masked(self) -> None:
        code = _code_lines(_run_block(_step(FETCH)))
        joined = "\n".join(code)
        self.assertIn(
            'OBJECT="s3://autom8y-terraform/duckdb-extensions/v1.4.4/${D1_PLATFORM:?',
            joined,
        )
        self.assertNotIn("linux_amd64", joined)
        self.assertNotIn("linux_arm64", joined)
        self.assertEqual(_HEX64.findall(joined), [])
        mask = code.index('echo "::add-mask::$FETCH_URL"')
        export = code.index('export MYSQL_SCANNER_FETCH_URL="$FETCH_URL"')
        self.assertLess(mask, export)
        # The two pins stay independent: the fetch step hands the caller's script no sha,
        # by env: or by export, so the script asserts its own table and the guard its row.
        step_code = "\n".join(_code_lines("\n".join(_step(FETCH))))
        self.assertNotIn("MYSQL_SCANNER_SHA256", step_code)
        self.assertNotIn("D1_EXPECTED_SHA256", step_code)

    def test_the_two_pins_live_only_in_the_select_step(self) -> None:
        for name in D1_STEPS:
            found = set(_HEX64.findall("\n".join(_code_lines("\n".join(_step(name))))))
            with self.subTest(step=name.strip()):
                if name == SELECT:
                    self.assertEqual(found, {AMD64_SHA256, ARM64_SHA256})
                else:
                    self.assertEqual(found, set())


# --- Behavior, from the run blocks themselves --------------------------------------------------


class D1PlatformRows(_SandboxCase):
    """The select step's two rows, and its fail-closed default."""

    def test_the_two_rows(self) -> None:
        for (runner_os, runner_arch), (platform, sha256) in ROWS.items():
            with self.subTest(host=f"{runner_os}/{runner_arch}"):
                result = self.select(runner_os, runner_arch)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(
                    self.box.kv("github_output"),
                    {"platform": platform, "sha256": sha256, "sha16": sha256[:16]},
                )

    def test_any_other_host_fails_closed_before_any_output(self) -> None:
        for runner_os, runner_arch in REFUSED_HOSTS:
            with self.subTest(host=f"{runner_os}/{runner_arch}"):
                result = self.select(runner_os, runner_arch)
                self.assertEqual(result.returncode, 1)
                self.assertIn("::error::", result.stdout)
                self.assertIn(f"runner.os={runner_os} runner.arch={runner_arch}", result.stdout)
                self.assertEqual(self.box.kv("github_output"), {})


class D1Amd64Unchanged(_SandboxCase):
    """On hosted Linux/X64 every effective string equals today's; arm64 gets its own."""

    def test_linux_x64_renders_todays_strings(self) -> None:
        got = self.pipeline("Linux", "X64")
        self.assertEqual(got["directory"], str(self.box.runner_temp) + TODAY_DIR_SUFFIX)
        self.assertEqual(got["cache_key"], TODAY_CACHE_KEY)
        self.assertEqual(got["object"], TODAY_OBJECT)
        self.assertEqual(got["aws_argv"], f"s3 presign {TODAY_OBJECT} --expires-in 1800")
        self.assertEqual(got["expected"], TODAY_EXPECTED)
        self.assertEqual(got["script_sha256"], "<unset>", "no sha is handed to the script; it asserts its own pin")

    def test_linux_arm64_renders_its_own_strings(self) -> None:
        got = self.pipeline("Linux", "ARM64")
        self.assertEqual(got["directory"], str(self.box.runner_temp) + "/duckdb-extensions/v1.4.4/linux_arm64")
        self.assertEqual(got["cache_key"], "duckdb-mysql-scanner-Linux-linux_arm64-v1.4.4-sha256-" + ARM64_SHA256[:16])
        self.assertEqual(
            got["object"],
            "s3://autom8y-terraform/duckdb-extensions/v1.4.4/linux_arm64/mysql_scanner.duckdb_extension.gz",
        )
        self.assertEqual(got["expected"], ARM64_SHA256)
        self.assertEqual(got["script_sha256"], "<unset>", "no sha is handed to the script; it asserts its own pin")
        self.assertNotEqual(got["cache_key"], TODAY_CACHE_KEY)


class D1CachePoisonGuard(_SandboxCase):
    """The guard refuses the other platform's bytes, whichever path brought them."""

    def test_arm64_refuses_amd64_bytes_naming_both_digests(self) -> None:
        result = self.guard("linux_arm64", ARM64_SHA256, AMD64_SHA256)
        self.assertEqual(result.returncode, 1)
        self.assertIn("sha256 mismatch", result.stdout)
        self.assertIn(f"expected {ARM64_SHA256[:12]}, computed {AMD64_SHA256[:12]}", result.stdout)

    def test_amd64_refuses_arm64_bytes_naming_both_digests(self) -> None:
        result = self.guard("linux_amd64", AMD64_SHA256, ARM64_SHA256)
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"expected {AMD64_SHA256[:12]}, computed {ARM64_SHA256[:12]}", result.stdout)

    def test_each_platform_accepts_its_own_bytes(self) -> None:
        for platform, sha256 in (("linux_amd64", AMD64_SHA256), ("linux_arm64", ARM64_SHA256)):
            with self.subTest(platform=platform):
                result = self.guard(platform, sha256, sha256)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(f"sha256 verified ({sha256})", result.stdout)

    def test_another_platforms_directory_fails_closed(self) -> None:
        result = self.guard("linux_arm64", ARM64_SHA256, ARM64_SHA256, directory_platform="linux_amd64")
        self.assertEqual(result.returncode, 1)
        self.assertIn("is not the linux_arm64 directory", result.stdout)

    def test_absent_binary_fails_closed(self) -> None:
        folder = self.box.runner_temp / "duckdb-extensions" / "v1.4.4" / "linux_arm64"
        folder.mkdir(parents=True)
        result = self.box.run(
            GUARD,
            {
                "D1_PLATFORM": "linux_arm64",
                "D1_EXPECTED_SHA256": ARM64_SHA256,
                "DUCKDB_EXTENSION_DIRECTORY": str(folder),
                "D1_TEST_DIGEST": ARM64_SHA256,
            },
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("pinned binary absent", result.stdout)

    def test_an_empty_selection_fails_closed(self) -> None:
        directory = self.box.place_binary("linux_arm64")
        for label, platform, expected in (("no platform", "", ARM64_SHA256), ("no sha", "linux_arm64", "")):
            with self.subTest(case=label):
                result = self.box.run(
                    GUARD,
                    {
                        "D1_PLATFORM": platform,
                        "D1_EXPECTED_SHA256": expected,
                        "DUCKDB_EXTENSION_DIRECTORY": directory,
                        # Even a digest equal to an empty expected value must not pass.
                        "D1_TEST_DIGEST": expected,
                    },
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("sha256 verified", result.stdout)


class D1Fetch(_SandboxCase):
    """The fetch step presigns only the selected object, masks the URL, and fails closed."""

    def fetch(self, platform: str, sha256: str, empty_presign: bool = False) -> subprocess.CompletedProcess[str]:
        env = {
            "D1_PLATFORM": platform,
            "D1_EXPECTED_SHA256": sha256,
            "DUCKDB_EXTENSION_DIRECTORY": str(self.box.runner_temp / "duckdb-extensions" / "v1.4.4" / platform),
        }
        if empty_presign:
            env["D1_TEST_PRESIGN_EMPTY"] = "1"
        return self.box.run(FETCH, env)

    def test_the_url_is_masked_before_anything_else_is_printed(self) -> None:
        result = self.fetch("linux_arm64", ARM64_SHA256)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines()[0], "::add-mask::https://presign.invalid/d1-test-object")

    def test_an_empty_presign_fails_closed_before_the_script(self) -> None:
        result = self.fetch("linux_arm64", ARM64_SHA256, empty_presign=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("returned an empty URL", result.stdout)
        self.assertIsNone(self.box.read("script.seen"))

    def test_an_empty_platform_fails_closed_before_the_presign(self) -> None:
        result = self.fetch("", ARM64_SHA256)
        self.assertNotEqual(result.returncode, 0)
        self.assertIsNone(self.box.read("aws.argv"))
        self.assertIsNone(self.box.read("script.seen"))

    def test_no_sha_is_handed_to_the_script(self) -> None:
        # The sandbox offers a selected sha in the step env on purpose: an export put back
        # would pass it on, and this reads RED. An empty sha is refused by the guard, not here.
        for sha256 in (ARM64_SHA256, ""):
            with self.subTest(sha=sha256[:12] or "empty"):
                (self.box.root / "script.seen").unlink(missing_ok=True)
                result = self.fetch("linux_arm64", sha256)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.box.kv("script.seen").get("sha256"), "<unset>")


if __name__ == "__main__":
    unittest.main()
