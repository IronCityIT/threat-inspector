"""Threat Inspector's call into the shared AI engine matches the engine's real contract.

``_consensus-store.yml`` calls ``IronCityIT/consensus-engine/.github/workflows/analyze.yml``
and reads ``needs.analyze.outputs.consensus_b64``. GitHub does not fail a run that reads an
output the called workflow no longer declares: the expression is just empty, the store step
records ``no_result`` and the scan still goes green. So the wiring is checked here, offline,
against a committed snapshot of the engine's ``workflow_call`` block:
``tests/fixtures/consensus_contract.json`` (the engine commit it was read from is recorded
in it).

Every job in ``.github/workflows/*.y*ml`` that ``uses:`` the engine is checked for:

* calling a different engine workflow than the one the snapshot describes;
* a ``with:`` key the engine does not declare, or a declared required input not passed;
* a literal ``with:`` value whose type disagrees with the declared type (``'false'`` for
  a boolean);
* ``secrets:`` that is neither ``inherit`` nor a mapping of declared secret names, a
  declared required secret not passed, or a secret passed as a literal instead of an
  expression;
* a ``needs.<engine job>.outputs.<name>`` reference to an output the engine does not declare.

When the engine changes: regenerate the snapshot from ``analyze.yml`` on ``main``, update
``source.commit``, and let this test say which caller must move. Do not loosen it.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
CONTRACT_FILE = Path(__file__).resolve().parent / "fixtures" / "consensus_contract.json"

ENGINE_PREFIX = "ironcityit/consensus-engine/"  # GitHub owner/repo are case-insensitive

EXPRESSION_RE = re.compile(r"^\s*\$\{\{.*\}\}\s*$", re.DOTALL)
# needs.<job>.outputs.<name>, also in the needs['<job>'].outputs['<name>'] form.
_NAME = r"(?:\.([A-Za-z_][A-Za-z0-9_-]*)|\[\s*['\"]([^'\"]+)['\"]\s*\])"
OUTPUT_REF_RE = re.compile(rf"\bneeds{_NAME}\.outputs{_NAME}")


def load_contract(path: Path = CONTRACT_FILE) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


CONTRACT = load_contract()


def load_workflows() -> dict[str, dict[str, Any]]:
    """Every workflow file in the repo, parsed with a YAML parser."""
    paths = sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")])
    return {path.name: yaml.safe_load(path.read_text(encoding="utf-8")) for path in paths}


def engine_jobs(workflow: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Jobs in ``workflow`` whose ``uses:`` points at the consensus-engine repository."""
    return {
        job_id: job
        for job_id, job in (workflow.get("jobs") or {}).items()
        if isinstance(job, dict) and str(job.get("uses", "")).lower().startswith(ENGINE_PREFIX)
    }


def _strings(node: Any) -> Iterator[str]:
    """Every string value in a parsed workflow (comments are not part of it)."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from _strings(value)
    elif isinstance(node, list):
        for item in node:
            yield from _strings(item)


def outputs_read_from(job_id: str, workflow: dict[str, Any]) -> set[str]:
    """Names read as ``needs.<job_id>.outputs.<name>`` anywhere in ``workflow``."""
    names = set()
    for text in _strings(workflow):
        for match in OUTPUT_REF_RE.finditer(text):
            job = match.group(1) or match.group(2)
            if job == job_id:
                names.add(match.group(3) or match.group(4))
    return names


def _type_matches(declared: str, value: Any) -> bool:
    """A literal must match the declared type; a whole expression resolves at runtime."""
    if isinstance(value, str) and EXPRESSION_RE.match(value):
        return True
    if declared == "boolean":
        return isinstance(value, bool)
    if declared == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return isinstance(value, str)


def contract_violations(
    job_id: str, job: dict[str, Any], contract: dict[str, Any], workflow: dict[str, Any]
) -> list[str]:
    """Every way the engine call ``job`` disagrees with ``contract``. Empty means it matches."""
    problems: list[str] = []

    uses = str(job.get("uses", ""))
    path = uses[len(ENGINE_PREFIX) :].partition("@")[0]
    if path != contract["source"]["path"]:
        problems.append(
            f"{job_id}: calls {path!r}, the contract is of {contract['source']['path']!r}"
        )

    declared_inputs: dict[str, Any] = contract["inputs"]
    passed_inputs = job.get("with") or {}
    if not isinstance(passed_inputs, dict):
        problems.append(f"{job_id}: 'with:' is not a mapping")
        passed_inputs = {}
    for name, spec in declared_inputs.items():
        if spec["required"] and name not in passed_inputs:
            problems.append(f"{job_id}: required input {name!r} is not passed")
    for name, value in passed_inputs.items():
        if name not in declared_inputs:
            problems.append(f"{job_id}: input {name!r} is not declared by the engine")
        elif not _type_matches(declared_inputs[name]["type"], value):
            problems.append(
                f"{job_id}: input {name!r} is {value!r}, declared {declared_inputs[name]['type']}"
            )

    declared_secrets: dict[str, Any] = contract["secrets"]
    passed_secrets = job.get("secrets")
    if passed_secrets == "inherit":
        # Every repository/org secret is forwarded, so required ones are present by
        # construction as long as they are provisioned; names cannot drift.
        pass
    elif passed_secrets is None or isinstance(passed_secrets, dict):
        passed_secrets = passed_secrets or {}
        for name, spec in declared_secrets.items():
            if spec["required"] and name not in passed_secrets:
                problems.append(f"{job_id}: required secret {name!r} is not passed")
        for name, value in passed_secrets.items():
            if name not in declared_secrets:
                problems.append(f"{job_id}: secret {name!r} is not declared by the engine")
            if not (isinstance(value, str) and EXPRESSION_RE.match(value)):
                problems.append(f"{job_id}: secret {name!r} is a literal, not an expression")
    else:
        problems.append(
            f"{job_id}: 'secrets:' is {passed_secrets!r}; expected 'inherit' or a mapping"
        )

    declared_outputs = set(contract["outputs"])
    for name in sorted(outputs_read_from(job_id, workflow) - declared_outputs):
        problems.append(f"{job_id}: reads output {name!r}, which the engine does not declare")

    return problems


def _callers() -> list[tuple[str, str, dict[str, Any], dict[str, Any]]]:
    """(workflow file, job id, job, parsed workflow) for every engine call in the repo."""
    return [
        (name, job_id, job, workflow)
        for name, workflow in load_workflows().items()
        for job_id, job in engine_jobs(workflow).items()
    ]


# --- the committed snapshot ---------------------------------------------------------


def test_snapshot_passes_the_json_gates() -> None:
    raw = CONTRACT_FILE.read_bytes()
    assert raw[:1] == b"{", "snapshot must start with '{'"
    assert raw[-2:] == b"}\n", "snapshot must end with '}' and a newline"
    json.loads(raw)


def test_snapshot_records_the_engine_commit_it_was_read_from() -> None:
    source = CONTRACT["source"]
    assert source["repo"] == "IronCityIT/consensus-engine"
    assert source["path"] == ".github/workflows/analyze.yml"
    assert re.fullmatch(r"[0-9a-f]{40}", source["commit"]), source


def test_snapshot_is_a_usable_contract() -> None:
    """Guards against a regeneration that silently empties the contract."""
    assert CONTRACT["inputs"], "snapshot declares no inputs"
    assert CONTRACT["secrets"], "snapshot declares no secrets"
    assert CONTRACT["outputs"], "snapshot declares no outputs"
    for name, spec in CONTRACT["inputs"].items():
        assert spec["type"] in {"string", "boolean", "number"}, (name, spec)
        assert isinstance(spec["required"], bool), (name, spec)
    for name, spec in CONTRACT["secrets"].items():
        assert set(spec) == {"required"}, f"secret {name!r}: names only, no values"


# --- the real callers ---------------------------------------------------------------


def test_threat_inspector_calls_the_engine() -> None:
    callers = {(name, job_id) for name, job_id, _, _ in _callers()}
    assert ("_consensus-store.yml", "analyze") in callers, callers


@pytest.mark.parametrize(
    ("workflow_name", "job_id", "job", "workflow"),
    _callers(),
    ids=[f"{name}:{job_id}" for name, job_id, _, _ in _callers()],
)
def test_engine_call_matches_the_contract(
    workflow_name: str, job_id: str, job: dict[str, Any], workflow: dict[str, Any]
) -> None:
    assert contract_violations(job_id, job, CONTRACT, workflow) == []


def test_store_step_reads_the_consensus_output() -> None:
    """The output this test protects is really the one the store step consumes."""
    workflow = load_workflows()["_consensus-store.yml"]
    assert outputs_read_from("analyze", workflow) == {"consensus_b64"}


# --- negative: the real caller, drifted, must fail ----------------------------------


def _real_caller() -> tuple[str, dict[str, Any], dict[str, Any]]:
    workflow = load_workflows()["_consensus-store.yml"]
    return "analyze", engine_jobs(workflow)["analyze"], workflow


def test_engine_renaming_the_consumed_output_is_caught() -> None:
    """The failure mode that motivates this test: consensus_b64 disappears upstream."""
    job_id, job, workflow = _real_caller()
    contract = copy.deepcopy(CONTRACT)
    contract["outputs"] = ["consensus_result_b64"]
    problems = contract_violations(job_id, job, contract, workflow)
    assert any("reads output 'consensus_b64'" in p for p in problems), problems


def test_engine_dropping_a_passed_input_is_caught() -> None:
    job_id, job, workflow = _real_caller()
    contract = copy.deepcopy(CONTRACT)
    del contract["inputs"]["client_id"]
    problems = contract_violations(job_id, job, contract, workflow)
    assert any("input 'client_id' is not declared" in p for p in problems), problems


def test_engine_making_an_unpassed_input_required_is_caught() -> None:
    job_id, job, workflow = _real_caller()
    contract = copy.deepcopy(CONTRACT)
    contract["inputs"]["api_url"]["required"] = True
    problems = contract_violations(job_id, job, contract, workflow)
    assert any("required input 'api_url' is not passed" in p for p in problems), problems


# --- negative: synthetic workflows, each kind of drift is reported ------------------


def _workflow(job_overrides: dict[str, Any] | None = None, reader: str = "") -> dict[str, Any]:
    """A minimal caller workflow: one engine job and one job reading its output."""
    engine: dict[str, Any] = {
        "uses": "IronCityIT/consensus-engine/.github/workflows/analyze.yml@main",
        "with": {"findings_json": "${{ needs.prep.outputs.findings_json }}"},
        "secrets": "inherit",
    }
    engine.update(job_overrides or {})
    return {
        "on": {"workflow_dispatch": {}},
        "jobs": {
            "engine": engine,
            "store": {
                "needs": ["engine"],
                "runs-on": "ubuntu-latest",
                "steps": [{"run": "echo", "env": {"X": reader}}],
            },
        },
    }


def _violations(workflow: dict[str, Any], contract: dict[str, Any] = CONTRACT) -> list[str]:
    jobs = engine_jobs(workflow)
    assert list(jobs) == ["engine"]
    return contract_violations("engine", jobs["engine"], contract, workflow)


def test_a_matching_synthetic_call_has_no_violations() -> None:
    workflow = _workflow(reader="${{ needs.engine.outputs.consensus_b64 }}")
    assert _violations(workflow) == []


def test_named_declared_secrets_have_no_violations() -> None:
    workflow = _workflow({"secrets": {"GROQ_API_KEY": "${{ secrets.GROQ_API_KEY }}"}})
    assert _violations(workflow) == []


def test_bogus_input_is_a_violation() -> None:
    workflow = _workflow({"with": {"findings_json": "x", "client_name": "acme"}})
    assert any("input 'client_name' is not declared" in p for p in _violations(workflow))


def test_bogus_secret_is_a_violation() -> None:
    workflow = _workflow({"secrets": {"INGEST_TOKEN": "${{ secrets.INGEST_TOKEN }}"}})
    assert any("secret 'INGEST_TOKEN' is not declared" in p for p in _violations(workflow))


@pytest.mark.parametrize(
    "reader",
    [
        "${{ needs.engine.outputs.consensus_json }}",
        "${{ needs['engine'].outputs['consensus_json'] }}",
        "prefix ${{ needs.engine.outputs.consensus_json || '' }} suffix",
    ],
)
def test_bogus_output_is_a_violation(reader: str) -> None:
    problems = _violations(_workflow(reader=reader))
    assert any("reads output 'consensus_json'" in p for p in problems), problems


def test_another_jobs_outputs_are_not_attributed_to_the_engine() -> None:
    workflow = _workflow(reader="${{ needs.prep.outputs.consensus_json }}")
    assert _violations(workflow) == []


def test_missing_required_input_is_a_violation() -> None:
    contract = copy.deepcopy(CONTRACT)
    contract["inputs"]["product"]["required"] = True
    problems = _violations(_workflow(), contract)
    assert any("required input 'product' is not passed" in p for p in problems), problems


def test_missing_required_secret_is_a_violation() -> None:
    contract = copy.deepcopy(CONTRACT)
    contract["secrets"]["GEMINI_API_KEY"]["required"] = True
    workflow = _workflow({"secrets": {"GROQ_API_KEY": "${{ secrets.GROQ_API_KEY }}"}})
    problems = _violations(workflow, contract)
    assert any("required secret 'GEMINI_API_KEY' is not passed" in p for p in problems), problems


def test_literal_secret_value_is_a_violation() -> None:
    workflow = _workflow({"secrets": {"GROQ_API_KEY": "not-an-expression"}})
    problems = _violations(workflow)
    assert any("secret 'GROQ_API_KEY' is a literal" in p for p in problems), problems


def test_unknown_secrets_keyword_is_a_violation() -> None:
    problems = _violations(_workflow({"secrets": "inherits"}))
    assert any("expected 'inherit' or a mapping" in p for p in problems), problems


def test_quoted_boolean_is_a_violation() -> None:
    workflow = _workflow({"with": {"findings_json": "x", "post_to_api": "false"}})
    problems = _violations(workflow)
    assert any("input 'post_to_api' is 'false', declared boolean" in p for p in problems), problems


def test_calling_a_different_engine_workflow_is_a_violation() -> None:
    workflow = _workflow({"uses": "IronCityIT/consensus-engine/.github/workflows/other.yml@main"})
    problems = _violations(workflow)
    assert any("calls '.github/workflows/other.yml'" in p for p in problems), problems
