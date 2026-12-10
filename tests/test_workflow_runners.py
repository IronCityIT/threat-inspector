"""Every workflow job runs on a GitHub-hosted runner.

The store-of-record rule for product repos is "GitHub-hosted runners only": the
repo is public, so a self-hosted runner would execute untrusted pull-request
code on our own hardware. A job whose `runs-on` names a label no hosted runner
carries (`self-hosted`, a custom NAS label, a runner group, or an expression
that may resolve to anything) does not fail either. It sits in "queued" with
no runner assigned, indefinitely, and nobody notices until a client asks why
their scan never arrived.

This test reads every file in .github/workflows/ and rejects any job that is
not pinned to a hosted image label. Jobs that call a reusable workflow
(`uses:`) have no `runs-on` of their own; the called workflow's jobs are
checked when this test reads that file.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW_DIR = ROOT / ".github" / "workflows"

# GitHub-hosted image labels: ubuntu-latest, ubuntu-24.04, windows-2022,
# macos-14, and so on. No `${{ }}`: an expression cannot be checked here and
# can resolve to an empty or unknown label at run time.
HOSTED_LABEL = re.compile(r"^(ubuntu|windows|macos)-[A-Za-z0-9][A-Za-z0-9.\-]*$")


def _label_problem(label: object) -> str | None:
    if not isinstance(label, str):
        return f"label {label!r} is not a string"
    if label == "self-hosted":
        return "self-hosted runner"
    if not HOSTED_LABEL.match(label):
        return f"label {label!r} is not a GitHub-hosted runner label"
    return None


def runner_problems(workflow: Any) -> list[str]:
    """Return one message per job that does not run on a GitHub-hosted runner."""
    if not isinstance(workflow, dict):
        return ["workflow is not a mapping"]
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return ["workflow has no jobs"]

    problems: list[str] = []
    for name, job in jobs.items():
        if not isinstance(job, dict):
            problems.append(f"{name}: job is not a mapping")
            continue
        if "runs-on" not in job:
            if "uses" not in job:
                problems.append(f"{name}: no runs-on and no reusable workflow")
            continue
        runs_on = job["runs-on"]
        if isinstance(runs_on, str):
            labels: list[object] = [runs_on]
        elif isinstance(runs_on, list) and runs_on:
            labels = list(runs_on)
        else:
            # A mapping is a runner group ({group:, labels:}); those are for
            # self-hosted or larger runners, never the standard hosted pool.
            problems.append(f"{name}: runs-on {runs_on!r} is not a hosted label")
            continue
        for label in labels:
            problem = _label_problem(label)
            if problem:
                problems.append(f"{name}: {problem}")
    return problems


WORKFLOW_FILES = sorted(WORKFLOW_DIR.glob("*.yml")) + sorted(WORKFLOW_DIR.glob("*.yaml"))


def test_workflows_are_found() -> None:
    # Guards the parametrised test below against silently checking nothing.
    assert WORKFLOW_FILES, f"no workflow files under {WORKFLOW_DIR}"


@pytest.mark.parametrize("path", WORKFLOW_FILES, ids=lambda p: p.name)
def test_every_job_runs_on_a_github_hosted_runner(path: Path) -> None:
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert runner_problems(workflow) == []


# A workflow that must be rejected. If the checker ever stops flagging this,
# the repo-wide test above is no longer proving anything.
BAD_WORKFLOW = """
on: workflow_dispatch
jobs:
  scan:
    runs-on: self-hosted
    steps:
      - run: echo scan
"""


def test_checker_rejects_a_self_hosted_job() -> None:
    problems = runner_problems(yaml.safe_load(BAD_WORKFLOW))
    assert problems == ["scan: self-hosted runner"]


@pytest.mark.parametrize(
    "runs_on",
    [
        ["self-hosted", "linux", "x64"],
        ["ubuntu-latest", "self-hosted"],
        "icit-nas",
        "linux",
        "",
        "${{ inputs.runner }}",
        {"group": "icit-runners", "labels": ["linux"]},
        [],
        None,
    ],
    ids=[
        "list-with-self-hosted",
        "hosted-plus-self-hosted",
        "custom-label",
        "bare-os-label",
        "empty-string",
        "expression",
        "runner-group",
        "empty-list",
        "null",
    ],
)
def test_checker_rejects_non_hosted_runs_on(runs_on: object) -> None:
    workflow = {"jobs": {"scan": {"runs-on": runs_on, "steps": []}}}
    assert runner_problems(workflow), f"{runs_on!r} should have been rejected"


@pytest.mark.parametrize(
    "runs_on",
    ["ubuntu-latest", "ubuntu-24.04", "windows-2022", "macos-14", ["ubuntu-latest"]],
)
def test_checker_accepts_hosted_labels(runs_on: object) -> None:
    workflow = {"jobs": {"scan": {"runs-on": runs_on, "steps": []}}}
    assert runner_problems(workflow) == []


def test_checker_allows_reusable_workflow_jobs_without_runs_on() -> None:
    workflow = {"jobs": {"pipeline": {"uses": "./.github/workflows/_consensus-store.yml"}}}
    assert runner_problems(workflow) == []


def test_checker_rejects_a_job_with_neither_runs_on_nor_uses() -> None:
    workflow = {"jobs": {"scan": {"steps": []}}}
    assert runner_problems(workflow) == ["scan: no runs-on and no reusable workflow"]
