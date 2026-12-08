"""The AI analysis call must match the shared engine's declared contract.

Every scan's AI analysis runs through a reusable workflow in
IronCityIT/consensus-engine. GitHub validates the `with:` keys of a
`workflow_call` only when a run starts, so a renamed or dropped engine input
shows up as a failed scheduled scan, not as a failed PR. This test makes that
drift a PR failure instead.

The contract of record is a verbatim copy of the engine's `on.workflow_call`
block, vendored at tests/fixtures/consensus_engine_analyze_contract.yml with
its source commit SHA. When the engine changes, re-copy that block; this test
then shows exactly which caller keys need to follow.
"""

from __future__ import annotations

import copy
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
CONTRACT = Path(__file__).resolve().parent / "fixtures" / "consensus_engine_analyze_contract.yml"
ENGINE_USES = "IronCityIT/consensus-engine/.github/workflows/analyze.yml@"

# Org-level secrets a product may hand to the engine (global CLAUDE.md list).
APPROVED_SECRETS = {
    "GROQ_API_KEY",
    "OPENROUTER_API_KEY",
    "GEMINI_API_KEY",
    "VIRUSTOTAL_API_KEY",
    "ABUSEIPDB_API_KEY",
}

EXPRESSION = re.compile(r"^\s*\$\{\{.*\}\}\s*$", re.DOTALL)


def _workflow_call(doc: dict[Any, Any]) -> dict[str, Any]:
    # PyYAML (YAML 1.1) loads the bare key `on` as the boolean True.
    trigger = doc.get("on", doc.get(True))
    assert isinstance(trigger, dict), "no `on:` mapping"
    block = trigger["workflow_call"]
    assert isinstance(block, dict)
    return block


def load_contract(path: Path = CONTRACT) -> dict[str, dict[str, Any]]:
    block = _workflow_call(yaml.safe_load(path.read_text(encoding="utf-8")))
    return {
        "inputs": block.get("inputs") or {},
        "secrets": block.get("secrets") or {},
        "outputs": block.get("outputs") or {},
    }


def engine_callers() -> list[tuple[str, str, dict[str, Any], str]]:
    """(workflow file, job id, job, raw workflow text) for every engine call."""
    found = []
    for path in sorted(WORKFLOWS.glob("*.y*ml")):
        text = path.read_text(encoding="utf-8")
        doc = yaml.safe_load(text)
        for job_id, job in (doc.get("jobs") or {}).items():
            if str(job.get("uses", "")).startswith(ENGINE_USES):
                found.append((path.name, job_id, job, text))
    return found


def _required(spec: dict[str, Any] | None) -> bool:
    return bool((spec or {}).get("required", False))


def _type_ok(declared: str, value: Any) -> bool:
    if isinstance(value, str) and EXPRESSION.match(value):
        return True  # resolved at run time; GitHub coerces expressions
    if declared == "boolean":
        return isinstance(value, bool)
    if declared == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return isinstance(value, str)


def contract_violations(
    job_id: str, job: dict[str, Any], workflow_text: str, contract: dict[str, dict[str, Any]]
) -> list[str]:
    problems: list[str] = []
    inputs, secrets, outputs = contract["inputs"], contract["secrets"], contract["outputs"]

    passed = job.get("with") or {}
    for key, value in passed.items():
        if key not in inputs:
            problems.append(f"input `{key}` is not declared by the engine")
            continue
        declared = (inputs[key] or {}).get("type", "string")
        if not _type_ok(declared, value):
            problems.append(f"input `{key}` must be {declared}, got {type(value).__name__}")
    for key, spec in inputs.items():
        if _required(spec) and key not in passed:
            problems.append(f"required input `{key}` is not passed")

    given = job.get("secrets")
    if given == "inherit":
        problems.append("secrets: inherit — the engine names its secrets; pass them by name")
        given = {}
    given = given or {}
    for key, value in given.items():
        if key not in secrets:
            problems.append(f"secret `{key}` is not declared by the engine")
        if key not in APPROVED_SECRETS:
            problems.append(f"secret `{key}` is not an approved org secret")
        if str(value).replace(" ", "") != f"${{{{secrets.{key}}}}}":
            problems.append(f"secret `{key}` must be passed by name as secrets.{key}")
    for key, spec in secrets.items():
        if _required(spec) and key not in given:
            problems.append(f"required secret `{key}` is not passed")

    read = re.findall(rf"needs\.{re.escape(job_id)}\.outputs\.([A-Za-z0-9_-]+)", workflow_text)
    for name in sorted(set(read)):
        if name not in outputs:
            problems.append(f"output `{name}` is read but not declared by the engine")

    return problems


CALLERS = engine_callers()


def test_the_vendored_contract_is_the_engine_analyze_workflow_call_block() -> None:
    header = CONTRACT.read_text(encoding="utf-8")
    assert re.search(r"Source commit .*: [0-9a-f]{40}\b", header), "fixture must carry its SHA"
    contract = load_contract()
    assert "consensus_b64" in contract["outputs"]
    assert contract["inputs"], "contract has no inputs; fixture is truncated"


def test_there_is_an_engine_caller_to_check() -> None:
    # Guard against a vacuous pass if the call is moved or its ref is reworded.
    assert CALLERS, f"no job uses {ENGINE_USES}* under .github/workflows"


@pytest.mark.parametrize(
    ("workflow", "job_id", "job", "text"), CALLERS, ids=[f"{c[0]}:{c[1]}" for c in CALLERS]
)
def test_caller_matches_the_engine_contract(
    workflow: str, job_id: str, job: dict[str, Any], text: str
) -> None:
    assert contract_violations(job_id, job, text, load_contract()) == []


# --- the check itself catches drift -----------------------------------------


def _first_caller() -> tuple[str, dict[str, Any], str]:
    _, job_id, job, text = CALLERS[0]
    return job_id, copy.deepcopy(job), text


def test_a_renamed_input_is_caught() -> None:
    job_id, job, text = _first_caller()
    job["with"]["product_name"] = job["with"].pop("product")
    problems = contract_violations(job_id, job, text, load_contract())
    assert "input `product_name` is not declared by the engine" in problems


def test_an_input_renamed_on_the_engine_side_is_caught() -> None:
    job_id, job, text = _first_caller()
    contract = load_contract()
    contract["inputs"]["product_name"] = contract["inputs"].pop("product")
    assert "input `product` is not declared by the engine" in contract_violations(
        job_id, job, text, contract
    )


def test_a_newly_required_engine_input_is_caught() -> None:
    job_id, job, text = _first_caller()
    contract = load_contract()
    contract["inputs"]["tenant_tier"] = {"type": "string", "required": True}
    assert "required input `tenant_tier` is not passed" in contract_violations(
        job_id, job, text, contract
    )


def test_a_wrongly_typed_input_is_caught() -> None:
    job_id, job, text = _first_caller()
    job["with"]["post_to_api"] = "false"
    assert "input `post_to_api` must be boolean, got str" in contract_violations(
        job_id, job, text, load_contract()
    )


def test_inherited_or_undeclared_secrets_are_caught() -> None:
    job_id, job, text = _first_caller()
    job["secrets"] = "inherit"
    assert any(
        "secrets: inherit" in p for p in contract_violations(job_id, job, text, load_contract())
    )
    job["secrets"] = {"VIRUSTOTAL_API_KEY": "${{ secrets.VIRUSTOTAL_API_KEY }}"}
    assert "secret `VIRUSTOTAL_API_KEY` is not declared by the engine" in contract_violations(
        job_id, job, text, load_contract()
    )


def test_an_unapproved_engine_secret_is_caught() -> None:
    job_id, job, text = _first_caller()
    job["secrets"] = {"IRONCITY_API_KEY": "${{ secrets.IRONCITY_API_KEY }}"}
    assert "secret `IRONCITY_API_KEY` is not an approved org secret" in contract_violations(
        job_id, job, text, load_contract()
    )


def test_reading_an_undeclared_output_is_caught() -> None:
    job_id, job, text = _first_caller()
    text += f"\n# ${{{{ needs.{job_id}.outputs.consensus_json }}}}\n"
    assert "output `consensus_json` is read but not declared by the engine" in contract_violations(
        job_id, job, text, load_contract()
    )
