"""Differential test: the Pydantic models against the approved JSON Schemas in TOOL_SCHEMAS.md."""
import copy
import json
import re
from pathlib import Path

import jsonschema
import pytest
from pydantic import ValidationError

from sentinel.schemas import TOOL_INPUTS

DOC = Path(__file__).parents[2] / "sentinel-planning" / "TOOL_SCHEMAS.md"
pytestmark = pytest.mark.skipif(not DOC.exists(), reason="planning documents not beside this checkout")


def documented():
    parts = re.split(r"^## `(sentinel_\w+)`", DOC.read_text(), flags=re.M)[1:]
    for name, body in zip(parts[::2], parts[1::2]):
        blocks = [json.loads(x) for x in re.findall(r"```json\n(.*?)\n```", body, re.S)]
        yield name, blocks[0], blocks[2]  # input schema, example request


def mutations(value):
    """Yield the value with one thing wrong or unusual about it, at any depth."""
    if isinstance(value, dict):
        yield {**value, "unexpected": 1}
        for k in value:
            yield {x: y for x, y in value.items() if x != k}
            for m in mutations(value[k]):
                yield {**value, k: m}
    elif isinstance(value, list):
        yield []
        yield value + value
        for i, item in enumerate(value):
            for m in mutations(item):
                yield value[:i] + [m] + value[i + 1:]
    elif isinstance(value, bool):
        yield "true"
        yield 1
    elif isinstance(value, int):
        yield from (0, -1, 101, 10**9, str(value))
    elif isinstance(value, str):
        yield from ("", "zzz", 7, "x" * 5000)


def accepts(model, value):
    try:
        model.model_validate_json(json.dumps(value))
        return True
    except ValidationError:
        return False


def test_tool_names_match():
    assert {n for n, _, _ in documented()} == set(TOOL_INPUTS)


@pytest.mark.parametrize("name,schema,example", list(documented()) if DOC.exists() else [])
def test_model_agrees_with_document(name, schema, example):
    model, checker = TOOL_INPUTS[name], jsonschema.Draft202012Validator(schema)
    assert accepts(model, example)
    looser = []
    for case in mutations(copy.deepcopy(example)):
        # Never more permissive than the approved schema. Stricter (URL checks) is allowed.
        if accepts(model, case) and not checker.is_valid(case):
            looser.append(case)
    assert not looser


@pytest.mark.parametrize("url", ["http://a@evil.test/", "http://ok.test\\@evil.test", "ftp://x.test",
                                 "http://", "http://x.test:99999", "http://x.test/\n", "//x.test"])
def test_hostile_urls_rejected(url):
    target = {"mode": "live", "target_url": url, "environment": "local", "profile": "passive_only"}
    assert not accepts(TOOL_INPUTS["sentinel_initialize_assessment"], {"schema_version": "2.0", "target": target})


def test_agent_cannot_set_data_mode_or_approval():
    for extra in ({"data_mode": "source_assisted"}, {"approved": True}):
        target = {"mode": "repository_audit", "repository_path": "/r", **extra}
        assert not accepts(TOOL_INPUTS["sentinel_initialize_assessment"], {"schema_version": "2.0", "target": target})
