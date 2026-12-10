"""
Docs consistency: the documentation must only name things that exist.

Plain regex checks over README.md, docs/*.md, desktop/README.md and
.env.example, compared with the code on this branch:

- every relative link resolves to a file (and its #anchor to a heading);
- every `make <target>` is a target in the Makefile;
- every variable in docs/CONFIG.md and .env.example is read by the code, and
  every Settings field is documented in docs/CONFIG.md;
- every `dast-ai <subcommand>` exists in the CLI;
- the agent and MCP tool lists in docs/REFERENCE.md match the registries.

Each failure names the file and the offending token.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent

# The changelog records history (old targets and files), so it is only
# checked for broken links.
CHANGELOG = ROOT / "docs" / "CHANGELOG.md"
DOCS = [ROOT / "README.md", ROOT / "desktop" / "README.md",
        *sorted((ROOT / "docs").glob("*.md"))]
CURRENT_DOCS = [p for p in DOCS if p != CHANGELOG]

_FENCE_RE = re.compile(r"^```[^\n]*\n(.*?)^```", re.MULTILINE | re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
_LINK_RE = re.compile(r"\[[^\]\n]*\]\(([^)\s]+)\)")
_HEADING_RE = re.compile(r"^#{1,6}\s+(.+?)\s*$", re.MULTILINE)


def _rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def _strip_fences(text: str) -> str:
    return _FENCE_RE.sub("", text)


def _code_snippets(text: str) -> list[str]:
    """Fenced block lines and inline code spans: where commands are written."""
    snippets: list[str] = []
    for block in _FENCE_RE.findall(text):
        snippets.extend(block.splitlines())
    snippets.extend(_INLINE_CODE_RE.findall(_strip_fences(text)))
    return snippets


def _slug(heading: str) -> str:
    """GitHub-style heading anchor."""
    text = heading.strip().lower().replace("`", "")
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def _anchors(path: Path) -> set[str]:
    return {_slug(h) for h in _HEADING_RE.findall(_strip_fences(path.read_text()))}


# ── links ────────────────────────────────────────────────────────────────────

def test_relative_links_resolve():
    problems = []
    for doc in DOCS:
        for target in _LINK_RE.findall(_strip_fences(doc.read_text())):
            if re.match(r"^[a-z][a-z0-9+.-]*:", target):  # http:, https:, mailto:
                continue
            path_part, _, anchor = target.partition("#")
            dest = (doc.parent / path_part).resolve() if path_part else doc
            if not dest.exists():
                problems.append(f"{_rel(doc)}: broken link {target!r}")
                continue
            if anchor and dest.suffix == ".md" and anchor not in _anchors(dest):
                problems.append(f"{_rel(doc)}: link {target!r} has no heading #{anchor}")
    assert not problems, "\n".join(problems)


# ── make targets ─────────────────────────────────────────────────────────────

def _make_targets() -> set[str]:
    text = (ROOT / "Makefile").read_text()
    return set(re.findall(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)\s*:(?!=)", text, re.MULTILINE))


# `make` in command position: start of a snippet or after ; && || | (
_MAKE_CMD_RE = re.compile(r"(?:^|[;&|(])\s*make\s+([^;&|]+)")


def test_make_targets_exist():
    targets = _make_targets()
    problems = []
    for doc in CURRENT_DOCS:
        for snippet in _code_snippets(doc.read_text()):
            for match in _MAKE_CMD_RE.finditer(snippet):
                for word in match.group(1).split():
                    if not re.fullmatch(r"[a-z][a-z0-9-]*", word):
                        break  # VAR=value, a comment, or punctuation ends the target list
                    if word not in targets:
                        problems.append(f"{_rel(doc)}: unknown make target {word!r}")
    assert not problems, "\n".join(problems)


# ── environment variables ────────────────────────────────────────────────────

def _settings_vars() -> set[str]:
    from dast.config import Settings
    return {name.upper() for name in Settings.model_fields}


def _code_vars() -> set[str]:
    """Variable names the code reads: Settings fields, literal os.environ /
    os.getenv reads, the .env export allowlist, Makefile variables and the
    desktop launcher's process.env reads."""
    from dast.config import _DOTENV_SHELL_VARS

    names = _settings_vars() | set(_DOTENV_SHELL_VARS)
    read_re = re.compile(
        r"(?:environ\.get|getenv)\(\s*[\"']([A-Z][A-Z0-9_]+)[\"']"
        r"|environ\[\s*[\"']([A-Z][A-Z0-9_]+)[\"']\s*\]")
    for folder in ("dast", "scripts"):
        for py in (ROOT / folder).rglob("*.py"):
            for a, b in read_re.findall(py.read_text(errors="ignore")):
                names.add(a or b)
    makefile = (ROOT / "Makefile").read_text()
    names.update(re.findall(r"^([A-Z][A-Z0-9_]*)\s*[?:]?=", makefile, re.MULTILINE))
    names.update(re.findall(r"\$\(call cmdline,([A-Z][A-Z0-9_]*)\)", makefile))
    names.update(re.findall(r"\$\(origin ([A-Z][A-Z0-9_]*)\)", makefile))
    names.update(re.findall(r"process\.env\.([A-Z][A-Z0-9_]*)",
                            (ROOT / "desktop" / "main.js").read_text()))
    return names


def _config_doc_vars() -> set[str]:
    """Variables named in the first column of the docs/CONFIG.md table."""
    names = set()
    for line in (ROOT / "docs" / "CONFIG.md").read_text().splitlines():
        if line.startswith("| `"):
            first_cell = line.split("|")[1]
            names.update(re.findall(r"`([A-Z][A-Z0-9_]+)`", first_cell))
    return names


def _env_example_vars() -> set[str]:
    text = (ROOT / ".env.example").read_text()
    return set(re.findall(r"^#?\s*([A-Z][A-Z0-9_]+)=", text, re.MULTILINE))


def test_documented_variables_exist_in_code():
    known = _code_vars()
    problems = [f"docs/CONFIG.md: variable {name!r} is not read by the code"
                for name in sorted(_config_doc_vars() - known)]
    problems += [f".env.example: variable {name!r} is not read by the code"
                 for name in sorted(_env_example_vars() - known)]
    assert not problems, "\n".join(problems)


def test_every_settings_field_is_documented():
    missing = sorted(_settings_vars() - _config_doc_vars())
    assert not missing, "\n".join(
        f"docs/CONFIG.md: Settings field {name!r} is not documented" for name in missing)


# ── CLI commands ─────────────────────────────────────────────────────────────

_CLI_RE = re.compile(r"(?<![\w-])dast-ai\s+([a-z][a-z0-9-]*)(?:\s+([a-z][a-z0-9-]*))?")


def test_cli_subcommands_exist():
    import click

    from dast.cli import main

    problems = []
    for doc in CURRENT_DOCS:
        for snippet in _code_snippets(doc.read_text()):
            for command, sub in _CLI_RE.findall(snippet):
                cmd = main.commands.get(command)
                if cmd is None:
                    problems.append(f"{_rel(doc)}: unknown command 'dast-ai {command}'")
                elif isinstance(cmd, click.Group) and sub and sub not in cmd.commands:
                    problems.append(f"{_rel(doc)}: unknown command 'dast-ai {command} {sub}'")
    assert not problems, "\n".join(problems)


# ── docs/REFERENCE.md registries ─────────────────────────────────────────────

def _section(text: str, heading_prefix: str) -> str:
    match = re.search(rf"^## {re.escape(heading_prefix)}.*?$(.*?)(?=^## |\Z)", text,
                      re.MULTILINE | re.DOTALL)
    assert match, f"docs/REFERENCE.md: section '## {heading_prefix}' not found"
    return match.group(0)


def test_reference_agents_match_registry():
    import dast.agents  # noqa: F401  (registers every agent)
    from dast.ai.coordinator import Coordinator

    registry = {name: cls.__module__.rsplit(".", 1)[-1]
                for name, cls in Coordinator._registry.items()}
    section = _section((ROOT / "docs" / "REFERENCE.md").read_text(), "Agents")
    count = re.search(r"^## Agents \((\d+)\)", section, re.MULTILINE)
    rows = dict(re.findall(r"^\| `([a-z0-9_]+)` \| `([a-z0-9_]+)` \|", section, re.MULTILINE))

    problems = []
    if not count or int(count.group(1)) != len(registry):
        problems.append(f"docs/REFERENCE.md: agent count heading should say ({len(registry)})")
    problems += [f"docs/REFERENCE.md: agent {name!r} is not registered"
                 for name in sorted(set(rows) - set(registry))]
    problems += [f"docs/REFERENCE.md: registered agent {name!r} is missing"
                 for name in sorted(set(registry) - set(rows))]
    problems += [f"docs/REFERENCE.md: agent {name!r} lives in {registry[name]!r}, not {mod!r}"
                 for name, mod in sorted(rows.items())
                 if name in registry and registry[name] != mod]
    assert not problems, "\n".join(problems)


def test_reference_mcp_tools_match_registry():
    from dast.tools import all_tools

    registered = {tool.name for tool in all_tools()}
    section = _section((ROOT / "docs" / "REFERENCE.md").read_text(), "MCP tools")
    count = re.search(r"serves (\d+) tools", section)
    listed = set()
    for line in section.splitlines():
        if line.startswith("| ") and not line.startswith("| Group") and "---" not in line:
            listed.update(re.findall(r"`([a-z0-9_]+)`", line.split("|")[2]))

    problems = []
    if not count or int(count.group(1)) != len(registered):
        problems.append(f"docs/REFERENCE.md: MCP tool count should say 'serves {len(registered)} tools'")
    problems += [f"docs/REFERENCE.md: tool {name!r} is not registered"
                 for name in sorted(listed - registered)]
    problems += [f"docs/REFERENCE.md: registered tool {name!r} is missing"
                 for name in sorted(registered - listed)]
    assert not problems, "\n".join(problems)
