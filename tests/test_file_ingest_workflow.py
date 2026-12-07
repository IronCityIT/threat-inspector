"""file-scan.yml's "Ingest exports" step, run the way the runner runs it.

The only dispatched File Ingestion run that failed at ingest (33225990519,
2026-08-29, on 6efe1df) died with

    ##[error]ingest exited with code 2
    no input files

It was dispatched with `files_path=examples`, and at that commit `examples/`
held nothing but `config.yaml` — not an export format any file module accepts.
The CLI failed closed, which is correct; the workflow simply had nothing to
ingest until the self-test fixtures landed (#11). The run before it died on
`ModuleNotFoundError: No module named 'yaml'`, because the step installed less
than the import chain needs.

Neither failure was visible to the test suite, because nothing here ran the CLI
the way the workflow does: same flags, same minimal dependency set (the step
installs seven packages, not requirements.txt). These tests do:

  * the step's invocation is read out of file-scan.yml, so if the workflow
    drifts (a flag renamed, the entry point moved) these tests break with it;
  * the dependency set is read out of the "Install ingestion dependencies"
    step, and any third-party import outside that set (plus what those packages
    themselves require) is refused in the subprocess — the runner would not
    have it installed;
  * the output is held to the workflow's own validation gate: first byte `{`,
    parses as JSON, carries modules_run / file_count / files_skipped / findings.
"""

from __future__ import annotations

import importlib.metadata
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
import registry
import yaml
from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "file-scan.yml"
SAMPLES = Path("examples") / "file-ingest-selftest"  # relative, as dispatched
ENTRY = "module_framework/ingest.py"

INSTALL_STEP = "Install ingestion dependencies"
INGEST_STEP = "Ingest exports"


# ---------------------------------------------------------------------------
# What the workflow actually says
# ---------------------------------------------------------------------------


def _workflow() -> dict:
    return yaml.safe_load(WORKFLOW.read_text())


def _step(name: str) -> dict:
    steps = _workflow()["jobs"]["ingest"]["steps"]
    matches = [s for s in steps if s.get("name") == name]
    assert len(matches) == 1, f"file-scan.yml has {len(matches)} step(s) named {name!r}"
    return matches[0]


def _dispatch_inputs() -> dict:
    wf = _workflow()
    # YAML 1.1 reads a bare `on:` key as the boolean True.
    on = wf.get("on", wf.get(True))
    return on["workflow_dispatch"]["inputs"]


def workflow_packages() -> list[str]:
    """The package names the install step passes to pip, in order."""
    words = shlex.split(_step(INSTALL_STEP)["run"])
    assert words[:2] == ["pip", "install"], f"unexpected install command: {words}"
    return [w for w in words[2:] if not w.startswith("-")]


def workflow_groups() -> list[str]:
    return list(_dispatch_inputs()["group"]["options"])


def file_module_names() -> list[str]:
    return sorted(registry.discover_files("file_modules"))


def sample_files() -> list[Path]:
    return sorted(p for p in (ROOT / SAMPLES).iterdir() if p.is_file() and p.name != "README.md")


# ---------------------------------------------------------------------------
# The runner's dependency set, enforced in the subprocess
# ---------------------------------------------------------------------------


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _install_closure(packages: list[str]) -> set[str]:
    """Distributions pip would install for `packages`: them plus their requires."""
    seen: set[str] = set()
    todo = [_norm(p) for p in packages]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        try:
            requires = importlib.metadata.requires(name) or []
        except importlib.metadata.PackageNotFoundError:
            continue  # not installed here; the subprocess will fail to import it anyway
        for spec in requires:
            req = Requirement(spec)
            if req.marker is None or req.marker.evaluate({"extra": ""}):
                todo.append(_norm(req.name))
    return seen


def blocked_imports() -> set[str]:
    """Top-level modules installed here that the workflow's runner would not have."""
    allowed = _install_closure(workflow_packages())
    blocked = set()
    for top, dists in importlib.metadata.packages_distributions().items():
        if top in sys.stdlib_module_names:
            continue
        if not any(_norm(d) in allowed for d in dists):
            blocked.add(top)
    return blocked


# Loaded as sitecustomize in the CLI subprocess: anything outside the workflow's
# install set raises ModuleNotFoundError, exactly as it would on the runner.
# Optional imports wrapped in try/except ImportError degrade the same way too.
_GUARD = """\
import importlib.abc
import os
import sys

_BLOCKED = frozenset(os.environ["ICIT_TEST_BLOCKED_IMPORTS"].split(","))


class _NotOnTheRunner(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        if name.partition(".")[0] in _BLOCKED:
            raise ModuleNotFoundError(
                f"No module named {name!r} (not installed by file-scan.yml)", name=name
            )
        return None


sys.meta_path.insert(0, _NotOnTheRunner())
"""


@pytest.fixture(scope="module")
def runner_env(tmp_path_factory) -> dict[str, str]:
    guard_dir = tmp_path_factory.mktemp("runner-guard")
    (guard_dir / "sitecustomize.py").write_text(_GUARD)
    # Coverage/PYTHON* hooks from the test process would import packages the
    # runner does not have; the runner's environment does not carry them either.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("COV_CORE", "PYTHON"))}
    env["PYTHONPATH"] = str(guard_dir)
    env["ICIT_TEST_BLOCKED_IMPORTS"] = ",".join(sorted(blocked_imports()))
    return env


def run_step(
    selection: list[str], source: list[str], env: dict[str, str]
) -> subprocess.CompletedProcess[bytes]:
    """The step's command line: python3 ingest.py SEL SRC --client --scan-id."""
    cmd = [sys.executable, ENTRY, *selection, *source, "--client", "selftest", "--scan-id", "t1"]
    return subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, timeout=300)


def assert_passes_the_workflow_gate(proc: subprocess.CompletedProcess[bytes]) -> dict:
    """The checks the step runs on results/findings.json, in the same order."""
    stderr = proc.stderr.decode(errors="replace")
    assert proc.returncode == 0, f"ingest exited with code {proc.returncode}\n{stderr}"
    assert proc.stdout[:1] == b"{", f"findings.json does not start with {{\n{stderr}"
    data = json.loads(proc.stdout)
    for key in ("modules_run", "file_count", "files_skipped", "findings"):
        assert key in data, f"findings.json has no {key!r}"
    assert data["file_count"] > 0, "no export was ingested"
    assert data["files_failed"] == [], f"a sample export failed to parse: {data['files_failed']}"
    return data


# ---------------------------------------------------------------------------
# The workflow still says what this test runs
# ---------------------------------------------------------------------------


def test_the_ingest_step_invokes_the_cli_with_the_flags_this_test_uses():
    run = _step(INGEST_STEP)["run"]
    for fragment in (
        f"python3 {ENTRY}",
        'SEL=(--modules "$MODULES")',
        'SEL=(--group "${GROUP:-ingest}")',
        'SRC=(--files-dir "$FILES_PATH")',
        'SRC=(--files "$FILES_PATH")',
        '--client "$CLIENT_NAME"',
        '--scan-id "$SCAN_ID"',
        "> results/findings.json 2> results/ingest-stderr.log",
    ):
        assert fragment in run, f"file-scan.yml ingest step no longer contains {fragment!r}"


def test_the_ingest_step_still_gates_on_what_this_test_checks():
    run = _step(INGEST_STEP)["run"]
    assert "head -c 1 results/findings.json" in run
    assert "python3 -m json.tool results/findings.json" in run
    for key in ("modules_run", "file_count", "files_skipped", "findings"):
        assert f"d['{key}']" in run, f"the step no longer reads {key!r}"


def test_the_runner_installs_a_minimal_set_not_requirements_txt():
    packages = workflow_packages()
    assert packages, "the install step installs nothing"
    assert not any("requirements" in p for p in packages)
    assert "-r" not in shlex.split(_step(INSTALL_STEP)["run"])


def test_the_dependency_guard_refuses_what_the_runner_lacks(runner_env):
    """Otherwise every test below could pass on packages CI happens to have."""
    assert "sqlalchemy" in runner_env["ICIT_TEST_BLOCKED_IMPORTS"].split(",")
    proc = subprocess.run(
        [sys.executable, "-c", "import sqlalchemy"],
        cwd=ROOT,
        env=runner_env,
        capture_output=True,
    )
    assert proc.returncode != 0
    assert b"not installed by file-scan.yml" in proc.stderr


# ---------------------------------------------------------------------------
# The step, run on the sample exports
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("group", workflow_groups())
def test_each_dispatchable_group_ingests_the_sample_directory(runner_env, group):
    data = assert_passes_the_workflow_gate(
        run_step(["--group", group], ["--files-dir", str(SAMPLES)], runner_env)
    )
    assert data["file_count"] == len(sample_files())
    assert data["files_skipped"] == []


@pytest.mark.parametrize("module", file_module_names())
def test_each_file_module_alone_ingests_the_sample_directory(runner_env, module):
    data = assert_passes_the_workflow_gate(
        run_step(["--modules", module], ["--files-dir", str(SAMPLES)], runner_env)
    )
    assert data["modules_run"] == [module]


@pytest.mark.parametrize("sample", sample_files(), ids=lambda p: p.name)
def test_each_sample_export_ingests_as_a_single_file(runner_env, sample):
    data = assert_passes_the_workflow_gate(
        run_step(["--group", "ingest"], ["--files", str(sample.relative_to(ROOT))], runner_env)
    )
    assert data["file_count"] == 1
    assert data["findings"], f"{sample.name} produced no findings"


def test_a_path_with_no_supported_export_fails_closed_with_exit_2(runner_env, tmp_path):
    """Run 33225990519: files_path pointed at a directory holding only config.yaml."""
    (tmp_path / "config.yaml").write_text("scan: {}\n")
    proc = run_step(["--group", "ingest"], ["--files-dir", str(tmp_path)], runner_env)
    assert proc.returncode == 2
    assert proc.stdout == b""
    assert b"no input files" in proc.stderr
