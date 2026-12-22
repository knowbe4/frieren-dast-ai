"""Short manual methods, one per vulnerability class, read on demand.

The assistant asks for one with the ``get_playbook`` tool when it starts on a class, so the
prompt does not carry all of them. A playbook says what to try beyond the agent of the
class, what counts as proof, and what looks like proof but is not.

One YAML file per class, named after its attack type. ``tests/unit/test_playbooks.py``
checks the format, the size, and that every tool and class named in it exists.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

_FOLDER = Path(__file__).parent
# Other names that a model or an operator uses for a class.
_ALIASES = {
    "sql_injection": "sqli", "path_traversal": "lfi", "file_read": "lfi", "rce": "cmdi",
    "command_injection": "cmdi", "template_injection": "ssti", "cross_session_idor": "idor", "bola": "idor",
    "graphql": "graphql_abuse", "graphql_idor": "graphql_abuse", "prompt_injection": "llm_injection",
    "authz_ladder": "bfla", "mass_assignment": "business_logic", "mfa": "mfa_bypass",
    "web_cache_deception": "cache_deception", "takeover": "subdomain_takeover", "sso": "oauth",
}


@lru_cache(maxsize=1)
def playbooks() -> Dict[str, Dict[str, Any]]:
    return {path.stem: yaml.safe_load(path.read_text(encoding="utf-8")) for path in sorted(_FOLDER.glob("*.yaml"))}


def known() -> List[str]:
    return list(playbooks())


def get(attack_type: str) -> Optional[Dict[str, Any]]:
    key = attack_type.strip().lower().replace("-", "_").replace(" ", "_")
    return playbooks().get(_ALIASES.get(key, key))


def render(playbook: Dict[str, Any]) -> str:
    steps = "\n".join(f"{number}. {step}" for number, step in enumerate(playbook["steps"], 1))
    return (f"{playbook['title']} ({playbook['attack_type']})\nUse when: {playbook['use_when']}\n"
            f"Steps:\n{steps}\nProof: {playbook['proof']}\n"
            "Not proof:\n" + "\n".join(f"- {item}" for item in playbook["not_proof"]) +
            f"\nTools: {', '.join(playbook['tools'])}\nRelated: {', '.join(playbook['related'])}")
