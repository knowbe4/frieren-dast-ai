"""get_playbook tool: the manual method for one vulnerability class."""

from __future__ import annotations

from typing import Any, Dict

from dast import playbooks
from dast.tools.base import Tool, register


async def _get_playbook(ctx: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    wanted = str(args.get("attack_type") or "")
    found = playbooks.get(wanted)
    if found is None:
        return {"ok": False, "error": f"no playbook for '{wanted[:40]}'", "available": playbooks.known()}
    return {"ok": True, "attack_type": found["attack_type"], "playbook": playbooks.render(found)}


register(Tool(
    name="get_playbook",
    description=(
        "Short method for one vulnerability class: what to try beyond the automatic agent, what "
        "counts as proof, and what looks like proof but is not. Read it once before you test a "
        "class by hand. Sends nothing to the target."
    ),
    input_schema={
        "type": "object",
        "properties": {"attack_type": {
            "type": "string", "enum": playbooks.known(), "description": "The class to read about."}},
        "required": ["attack_type"],
    },
    handler=_get_playbook,
    tags=["knowledge"],
))
