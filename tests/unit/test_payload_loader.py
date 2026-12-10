"""Payload loader: categories resolve only to YAML files directly in dast/payloads/.

Some categories come from outside the code (Intruder ``attack_types`` in a request
body, configured attack types), so a category must never name a file elsewhere.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from dast.payloads import loader

_CATEGORIES = sorted(p.stem for p in Path(loader._PAYLOADS_DIR).glob("*.yaml"))


@pytest.fixture()
def outside_yaml(tmp_path):
    """A payload-shaped YAML file outside the payloads directory, and the
    category string that would reach it by traversal."""
    target = tmp_path / "planted.yaml"
    target.write_text("payloads:\n  g:\n    - PLANTED\n", encoding="utf-8")
    rel = os.path.relpath(str(target)[: -len(".yaml")], loader._PAYLOADS_DIR)
    loader._load.cache_clear()
    yield rel
    loader._load.cache_clear()


def test_real_categories_exist():
    assert "sqli" in _CATEGORIES and "xss" in _CATEGORIES


@pytest.mark.parametrize("category", _CATEGORIES)
def test_every_shipped_category_still_loads(category):
    data = loader._load(f"{category}.yaml")
    assert isinstance(data, dict)
    assert isinstance(loader.get_all_payloads(category), list)


def test_traversal_category_does_not_read_outside_file(outside_yaml):
    with pytest.raises(ValueError):
        loader.get_all_payloads(outside_yaml)
    with pytest.raises(ValueError):
        loader.get_payloads(outside_yaml, "g")


@pytest.mark.parametrize("category", [
    "../../etc/x", "..", "sqli/../xss", "/etc/passwd", "SQLI", "sqli.yaml",
    "", "sqli\x00", "a" * 300, "x y",
])
def test_malformed_category_is_rejected(category):
    with pytest.raises(ValueError):
        loader.get_all_payloads(category)


def test_unknown_category_raises_file_not_found_as_before():
    with pytest.raises(FileNotFoundError):
        loader.get_all_payloads("no_such_category")


def test_payload_generator_seeds_skip_bad_categories(outside_yaml):
    from dast.ai.payload_generator import _deterministic_seeds
    from dast.models import Endpoint

    endpoint = Endpoint(url="https://target.test/a", method="GET")
    assert _deterministic_seeds(endpoint, [outside_yaml, "no_such_category"]) == []


def test_intruder_traversal_attack_type_gets_no_payloads(outside_yaml):
    from types import SimpleNamespace

    from dast.proxy.api import intruder_routes

    ctx = SimpleNamespace(intruder_jobs={}, _scan_cfg=None)
    app = FastAPI()
    app.include_router(intruder_routes.make_router(ctx))
    resp = TestClient(app).post("/api/intruder/run", json={
        "method": "GET", "url": "https://target.test/?q=1",
        "body": "", "payload_source": "yaml",
        "attack_types": [outside_yaml, "../x", "no_such_category"],
    })
    assert resp.status_code == 400
    assert resp.json() == {"error": "No payloads available for the selected configuration."}
    assert ctx.intruder_jobs == {}
