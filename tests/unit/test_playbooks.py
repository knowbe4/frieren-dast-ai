"""Class playbooks: the format of every file, and the tool that serves them."""

import asyncio
from pathlib import Path

import pytest

import dast.agents  # noqa: F401 - registers the agents
from dast import playbooks
from dast.ai.coordinator import Coordinator
from dast.tools import all_tools, get_tool
from dast.utils.scan_window import OFFLINE_TOOLS

FIELDS = {"attack_type", "title", "use_when", "steps", "proof", "not_proof", "tools", "related"}
TOOLS = {tool.name for tool in all_tools()}


@pytest.mark.parametrize("name", playbooks.known())
def test_format(name) -> None:
    book = playbooks.playbooks()[name]
    assert set(book) == FIELDS and book["attack_type"] == name
    for field in ("title", "use_when", "proof"):
        assert isinstance(book[field], str) and book[field].strip()
    assert 4 <= len(book["steps"]) <= 6 and 1 <= len(book["not_proof"]) <= 4
    assert all(isinstance(item, str) and item.strip() for key in ("steps", "not_proof") for item in book[key])
    assert set(book["tools"]) <= TOOLS, "names a tool that does not exist"
    assert name not in book["related"]
    assert len(playbooks.render(book)) < 2_000, "a playbook is short: it is read in the middle of a run"


def test_every_class_named_exists() -> None:
    classes = set(Coordinator._registry) | {"cache_deception", "auth_bypass"}
    named = set(playbooks.known()) | {c for b in playbooks.playbooks().values() for c in b["related"]}
    assert not named - classes
    assert set(playbooks._ALIASES.values()) <= set(playbooks.known())
    assert not set(playbooks._ALIASES) & set(playbooks.known())


def test_no_stray_files() -> None:
    folder = Path(playbooks.__file__).parent
    assert {p.name for p in folder.iterdir() if p.name != "__pycache__"} == \
        {"__init__.py", *(f"{name}.yaml" for name in playbooks.known())}


def ask(attack_type):
    return asyncio.run(get_tool("get_playbook").handler(None, {"attack_type": attack_type}))


@pytest.mark.parametrize("wanted,given", [
    ("sqli", "sqli"), ("SQL Injection", "sqli"), ("path-traversal", "lfi"), ("bola", "idor")])
def test_tool_finds_a_class_by_its_usual_names(wanted, given) -> None:
    answer = ask(wanted)
    assert answer["ok"] and answer["attack_type"] == given
    assert "Proof:" in answer["playbook"] and "Not proof:" in answer["playbook"]


def test_unknown_class_lists_what_exists() -> None:
    answer = ask("teleport")
    assert answer["ok"] is False and answer["available"] == playbooks.known()


def test_reading_needs_no_target_and_no_testing_hours() -> None:
    assert "get_playbook" in OFFLINE_TOOLS
