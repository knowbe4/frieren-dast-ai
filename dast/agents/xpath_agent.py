"""XPath injection agent: a parameter that is concatenated into a query over XML.

The added conditions count the root elements of the document, which is always one.
``count(/*)`` is not valid SQL, so a database behind the parameter answers all four
probes alike and is left to the SQL agent. The proof itself lives in ``logic_oracle``.
"""

from __future__ import annotations

import re
from typing import List

from dast.agents.logic_oracle import LogicProbe, QueryLogicAgent
from dast.ai.coordinator import Coordinator

# (closes the value, reopens it): '...', contains(x,'...') and the same with ".
_PLACES = (("'", "'1'='2"), ("')", "contains('1','2"), ('"', '"1"="2'), ('")', 'contains("1","2'))


class XpathAgent(QueryLogicAgent):
    name = "XPath Injection Agent"
    attack_type = "xpath"
    description = (
        "XPath injection: conditions added to a query over an XML document, proven by the "
        "logic of the answers or by an XPath syntax error"
    )
    language = "XPath"
    cwe = "CWE-643"
    fix = "Pass it as an XPath variable, or accept only expected characters."
    # Any value may end up in a query; these never hold one.
    param_name_re = re.compile(r"^(?!.*(?:token|csrf|nonce|password|passwd|submit|button|captcha)).+", re.IGNORECASE)
    max_params = 3
    error_re = re.compile(
        r"\bXPathException\b|\bXPathEvalError\b|\bxmlXPath\w+\b|SimpleXMLElement::xpath\(\)|"
        r"DOMXPath::(?:query|evaluate)\(\)|javax\.xml\.xpath|javax\.xml\.transform\.TransformerException|"
        r"System\.Xml\.XPath|org\.apache\.xpath|Nokogiri::XML::XPath|net\.sf\.saxon|"
        r"lxml\.etree\.XPath|Invalid XPath|XPath syntax error|XPST0003",
        re.IGNORECASE)

    def breaking(self, value: str) -> str:
        return f"{value}'\""

    def probes(self, value: str, broad: bool) -> List[LogicProbe]:
        # With "or" the value itself must match nothing: in a sign-in query a real user
        # name would make both the true and the false probes succeed.
        word, start = ("or", "zqdast") if broad else ("and", value)
        places = [(f"{start}{close}", reopen if broad else reopen.replace("2", "1"))
                  for close, reopen in _PLACES]
        if value.isdigit():
            places.insert(0, ("987654321", "1=2") if broad else (value, "1=1"))
        return [self._probe_at(head, tail, word) for head, tail in places]

    @staticmethod
    def _probe_at(head: str, tail: str, word: str) -> LogicProbe:
        def at(condition: str) -> str:
            return f"{head} {word} {condition} {word} {tail}"
        return LogicProbe(
            true_a=at("count(/*)=1"), false_a=at("count(/*)=2"),
            true_b=at("not(count(/*)=2)"), false_b=at("not(count(/*)=1)"))


Coordinator.register(XpathAgent)
