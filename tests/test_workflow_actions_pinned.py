"""Every GitHub Action a workflow pulls in must be pinned to a full commit SHA.

A tag (`@v4`) or branch (`@main`) can be moved by the upstream owner at any
time, so whatever it points to runs with this repo's token and secrets. The
pipeline-security standard therefore requires `owner/repo@<40-hex SHA>` with a
`# vX.Y.Z` comment on the same line, so a reviewer can see which release the
SHA is.

Exempt:
  * local actions and reusable workflows (`./...`): they come from this commit.
  * the refs in ALLOWED_UNPINNED, each with its reason.

The workflows are read with a YAML parser, so only real `uses:` keys (job-level
reusable-workflow calls and step actions) are checked, never a `uses:` that
happens to sit in a comment or a `run:` script.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW_DIR = ROOT / ".github" / "workflows"

_SHA_REF = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
_VERSION_COMMENT = re.compile(r"#\s*v\d+\.\d+\.\d+\b")

# First-party reusable workflow, deliberately left on its branch ref: the
# consensus engine is IronCityIT's own single source of truth for AI analysis
# and is released from its protected `main`. Exact ref only, so a new or changed
# call to it still has to be pinned or added here on purpose.
ALLOWED_UNPINNED = {
    "IronCityIT/consensus-engine/.github/workflows/analyze.yml@main",
}


def _uses_nodes(text: str) -> list[yaml.ScalarNode]:
    """Return the value node of every job-level and step-level `uses:`."""
    root = yaml.compose(text, Loader=yaml.SafeLoader)
    if not isinstance(root, yaml.MappingNode):
        return []

    def get(node: yaml.Node, key: str) -> yaml.Node | None:
        if isinstance(node, yaml.MappingNode):
            for k, v in node.value:
                if isinstance(k, yaml.ScalarNode) and k.value == key:
                    return v
        return None

    found: list[yaml.ScalarNode] = []
    jobs = get(root, "jobs")
    if not isinstance(jobs, yaml.MappingNode):
        return found
    for _name, job in jobs.value:
        uses = get(job, "uses")
        if isinstance(uses, yaml.ScalarNode):
            found.append(uses)
        steps = get(job, "steps")
        if isinstance(steps, yaml.SequenceNode):
            for step in steps.value:
                uses = get(step, "uses")
                if isinstance(uses, yaml.ScalarNode):
                    found.append(uses)
    return found


def unpinned_uses(text: str, filename: str) -> list[str]:
    """Return one `file:line: reason` entry per non-compliant `uses:`."""
    lines = text.splitlines()
    problems: list[str] = []
    for node in _uses_nodes(text):
        ref = node.value.strip()
        lineno = node.start_mark.line + 1
        where = f"{filename}:{lineno}: uses: {ref}"
        if ref.startswith("./") or ref in ALLOWED_UNPINNED:
            continue
        if not _SHA_REF.match(ref):
            problems.append(f"{where} is not pinned to a 40-character commit SHA")
        elif not _VERSION_COMMENT.search(lines[node.start_mark.line]):
            problems.append(f"{where} has no '# vX.Y.Z' comment on the same line")
    return problems


def _workflow_files() -> list[Path]:
    return sorted([*WORKFLOW_DIR.glob("*.yml"), *WORKFLOW_DIR.glob("*.yaml")])


def test_workflow_dir_has_workflows():
    # Guards the real-repo test below against passing vacuously.
    assert _workflow_files(), f"no workflow files found in {WORKFLOW_DIR}"


@pytest.mark.parametrize("path", _workflow_files(), ids=lambda p: p.name)
def test_every_action_in_repo_workflows_is_sha_pinned(path: Path):
    text = path.read_text(encoding="utf-8")
    problems = unpinned_uses(text, f".github/workflows/{path.name}")
    assert not problems, "Unpinned action references:\n" + "\n".join(problems)


def _wf(uses_line: str) -> str:
    return (
        "on: push\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: {uses_line}\n"
    )


SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"


@pytest.mark.parametrize(
    "uses_line",
    [
        pytest.param("actions/checkout@v4", id="major-tag"),
        pytest.param("actions/checkout@v7.0.1  # v7.0.1", id="full-tag"),
        pytest.param("actions/checkout@3d3c42e  # v7.0.1", id="short-sha"),
        pytest.param("actions/checkout@main", id="branch"),
        pytest.param("actions/checkout", id="no-ref"),
        pytest.param(f"actions/checkout@{SHA.upper()}  # v7.0.1", id="uppercase-sha"),
        pytest.param(f"actions/checkout@{SHA}", id="sha-without-version-comment"),
        pytest.param(f"actions/checkout@{SHA}  # latest", id="sha-with-non-version-comment"),
        pytest.param(
            "IronCityIT/consensus-engine/.github/workflows/other.yml@main",
            id="other-first-party-branch",
        ),
    ],
)
def test_rejects_unpinned_reference(uses_line: str):
    problems = unpinned_uses(_wf(uses_line), "wf.yml")
    assert len(problems) == 1
    # The report names the file and the line of the offending `uses:`.
    assert problems[0].startswith("wf.yml:6: uses: ")


def test_rejects_unpinned_job_level_reusable_workflow():
    text = "on: push\njobs:\n  call:\n    uses: some-org/repo/.github/workflows/x.yml@v1\n"
    assert unpinned_uses(text, "wf.yml") == [
        "wf.yml:4: uses: some-org/repo/.github/workflows/x.yml@v1 "
        "is not pinned to a 40-character commit SHA"
    ]


@pytest.mark.parametrize(
    "uses_line",
    [
        pytest.param(f"actions/checkout@{SHA} # v7.0.1", id="pinned-with-comment"),
        pytest.param(f"actions/upload-artifact/merge@{SHA}  # v7.0.2", id="pinned-subpath-action"),
        pytest.param("./.github/actions/setup", id="local-action"),
        pytest.param("./.github/workflows/_consensus-store.yml", id="local-reusable-workflow"),
    ],
)
def test_accepts_pinned_or_local_reference(uses_line: str):
    assert unpinned_uses(_wf(uses_line), "wf.yml") == []


def test_accepts_local_reusable_workflow_at_job_level():
    text = "on: push\njobs:\n  call:\n    uses: ./.github/workflows/_report-failure.yml\n"
    assert unpinned_uses(text, "wf.yml") == []


def test_allowlisted_consensus_engine_call_is_accepted():
    text = "on: push\njobs:\n  analyze:\n    uses: IronCityIT/consensus-engine/.github/workflows/analyze.yml@main\n"
    assert unpinned_uses(text, "wf.yml") == []


def test_ignores_uses_text_outside_uses_keys():
    text = (
        "on: push\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      # uses: actions/checkout@v4\n"
        "      - run: \"echo 'uses: actions/checkout@v4'\"\n"
        "        with:\n"
        "          uses: actions/checkout@v4\n"
    )
    assert unpinned_uses(text, "wf.yml") == []
