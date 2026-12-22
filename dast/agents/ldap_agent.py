"""LDAP injection agent: a parameter that is concatenated into a directory filter.

The added conditions use ``objectClass``, which every entry has, and a common name that
no entry has. The probes are searches: nothing is bound, added or modified. The proof
itself lives in ``logic_oracle``.
"""

from __future__ import annotations

import re
from typing import List

from dast.agents.logic_oracle import LogicProbe, QueryLogicAgent
from dast.ai.coordinator import Coordinator

_NOBODY = "zqdastnobody"


class LdapAgent(QueryLogicAgent):
    name = "LDAP Injection Agent"
    attack_type = "ldap"
    description = (
        "LDAP injection: conditions added to a directory search filter, proven by the "
        "logic of the answers or by a filter syntax error"
    )
    language = "LDAP"
    cwe = "CWE-90"
    fix = "Escape it (RFC 4515) before use."
    # Values an application looks up in a directory.
    param_name_re = re.compile(
        r"user|uid|login|account|name|mail|phone|member|employee|person|people|contact|group|"
        r"dept|department|role|search|query|filter|^q$|^cn$|^dn$|^ou$|^sn$|ldap|directory",
        re.IGNORECASE)
    error_re = re.compile(
        r"javax\.naming\.(?:directory\.)?\w*Exception|com\.sun\.jndi\.ldap|\bLDAPException\b|"
        r"\bldap_(?:search|list|read)(?:_ext)?\(\)|Bad search filter|\bLDAPInvalidFilterError\b|"
        r"\bldap\.FILTER_ERROR\b|ldap3\.core\.exceptions|System\.DirectoryServices|"
        r"search filter is invalid|invalid (?:LDAP )?(?:search )?filter syntax|"
        r"Unbalanced parenthes[ie]s in (?:LDAP )?filter",
        re.IGNORECASE)

    def breaking(self, value: str) -> str:
        return f"{value})((("

    def probes(self, value: str, broad: bool) -> List[LogicProbe]:
        # Inside "and" the value must match everyone, inside "or" it must match no one.
        starts = ("*", _NOBODY) if broad else (value,)
        # objectClass and "*" sit in one true and one false probe, and so does the negation.
        return [LogicProbe(
            true_a=f"{start})(objectClass=*",
            false_a=f"{start})(cn={_NOBODY}",
            true_b=f"{start})(!(cn={_NOBODY})",
            false_b=f"{start})(!(objectClass=*)",
        ) for start in starts]


Coordinator.register(LdapAgent)
