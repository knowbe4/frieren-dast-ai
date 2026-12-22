"""Subdomain takeover agent: a DNS name that points at a service nobody holds any more.

Looks at the scanned host and at the in-scope hosts its page refers to. Two signs, and a
name is reported only when one of them is complete:

- **Unclaimed at the provider.** The name is an alias (CNAME) of a hosting provider, and the
  provider's own answer for the name says that no site is registered.
- **Alias to a name that does not exist.** The alias ends in a provider name that customers
  choose and that DNS says is free, or in a domain that is not registered at all.

Detection only: Frieren never claims the name, so the finding stays below "proven". An alias
alone, or the provider's text without the alias, is not reported.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from dast.ai.agent_base import AgentFinding, VulnAgent
from dast.ai.coordinator import Coordinator
from dast.proxy.plugin_manager import log_event
from dast.scanners.active_checks import _fmt_http_pair, _send
from dast.utils.logger import get_logger

if TYPE_CHECKING:
    import httpx
    from dast.scanners.active_checks import CheckTarget
    from dast.scanners.collaborator import CollaboratorService

logger = get_logger(__name__)


@dataclass(frozen=True)
class _Provider:
    name: str
    alias: "re.Pattern[str]"            # where the alias ends
    says_unclaimed: Optional[str] = None    # text of its page for a name nobody holds
    free_when_missing: bool = False     # a customer can register the missing name


def _ends(*suffixes: str) -> "re.Pattern[str]":
    return re.compile(r"(?:^|\.)(?:" + "|".join(suffixes) + r")$", re.IGNORECASE)


_PROVIDERS = (
    _Provider("GitHub Pages", _ends(r"github\.io"), "There isn't a GitHub Pages site here."),
    _Provider("Heroku", _ends(r"herokuapp\.com", r"herokudns\.com"), "herokucdn.com/error-pages/no-such-app.html"),
    _Provider("Amazon S3", _ends(r"s3[.-][a-z0-9.-]*amazonaws\.com", r"s3\.amazonaws\.com"),
              "The specified bucket does not exist"),
    _Provider("Bitbucket", _ends(r"bitbucket\.io"), "Repository not found"),
    _Provider("Surge", _ends(r"surge\.sh"), "project not found"),
    _Provider("Pantheon", _ends(r"pantheonsite\.io"), "404 error unknown site!"),
    _Provider("ReadMe", _ends(r"readme\.io"), "Project doesnt exist... yet!"),
    _Provider("Help Scout", _ends(r"helpscoutdocs\.com"), "No settings were found for this company:"),
    _Provider("Azure", _ends(r"azurewebsites\.net", r"cloudapp\.azure\.com", r"cloudapp\.net", r"trafficmanager\.net",
                             r"blob\.core\.windows\.net", r"azure-api\.net"), free_when_missing=True),
    _Provider("AWS Elastic Beanstalk", _ends(r"elasticbeanstalk\.com"), free_when_missing=True),
)
_MAX_CHAIN = 6
_MAX_HOSTS = 25
_DNS_TIMEOUT_S = 4.0
_HOST_RE = re.compile(r"(?:https?:)?//((?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})", re.IGNORECASE)

_CHECKED: Set[str] = set()
_SILENT: Dict[str, int] = {}     # host -> times DNS did not answer for it
_MAX_SILENT = 2


def reset() -> None:
    _CHECKED.clear()
    _SILENT.clear()


def related_hosts(entry: object, is_in_scope: Callable[[str], bool]) -> List[str]:
    """In-scope hosts that a captured response refers to, in its body or its headers."""
    headers = {k.lower(): str(v) for k, v in (getattr(entry, "response_headers", None) or {}).items()}
    policy = headers.get("content-security-policy", "")
    text = (getattr(entry, "response_body", None) or b"")[:1_000_000].decode("utf-8", "replace")
    names = _HOST_RE.findall(f"{text} {policy} {headers.get('link', '')}")
    # A policy may name hosts without a scheme.
    names += [word for word in policy.split() if re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,24}", word, re.IGNORECASE)]
    own = (getattr(entry, "host", "") or "").split(":")[0].lower()
    found = [name for name in dict.fromkeys(n.lower() for n in names) if name != own]
    return [name for name in found if is_in_scope(f"https://{name}/")][:_MAX_HOSTS]


class DnsUnavailableError(RuntimeError):
    """DNS gave no answer, so nothing is known about the name."""


def _query(name: str, record: str) -> Tuple[bool, List[str]]:
    """(whether the name exists, its answers). Raises when DNS does not say."""
    import dns.exception
    import dns.resolver
    try:
        answer = dns.resolver.resolve(name, record, lifetime=_DNS_TIMEOUT_S, search=False)
        return True, [str(r.target if record == "CNAME" else r).rstrip(".").lower() for r in answer]
    except dns.resolver.NXDOMAIN:
        return False, []
    except dns.resolver.NoAnswer:
        return True, []
    except (dns.exception.DNSException, UnicodeError, ValueError) as exc:
        raise DnsUnavailableError(f"{record} {name}: {str(exc)[:160]}") from exc


def alias_chain(host: str) -> Tuple[List[str], bool]:
    """(names the host is an alias of, whether the last one does not exist)."""
    chain: List[str] = []
    name = host
    while len(chain) < _MAX_CHAIN:
        exists, targets = _query(name, "CNAME")
        if not exists:
            return chain, True
        if not targets or targets[0] in chain:
            break
        name = targets[0]
        chain.append(name)
    if chain:
        return chain, not _query(name, "A")[0]
    return chain, False


def _domain_is_unregistered(name: str) -> bool:
    """The last two labels do not exist. For ``x.co.uk`` that is ``co.uk``, which does, so
    a longer public suffix gives a miss and never a false report."""
    domain = ".".join(name.split(".")[-2:])
    return not _query(domain, "NS")[0] and not _query(domain, "SOA")[0]


class SubdomainTakeoverAgent(VulnAgent):
    name = "Subdomain Takeover Agent"
    attack_type = "subdomain_takeover"
    description = (
        "Subdomain takeover: a DNS alias to a hosting provider or domain where the name "
        "is free for anyone to register"
    )

    async def run(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        collaborator: Optional["CollaboratorService"] = None,
    ) -> List[AgentFinding]:
        findings, unanswered = [], False
        for host in dict.fromkeys([urlsplit(target.url).hostname or "", *(target.related_hosts or [])]):
            if not _is_public_name(host) or (host in _CHECKED and not target.only_attack_types):
                continue
            _CHECKED.add(host)
            try:
                finding = await self._check(host, target, client)
            except DnsUnavailableError as exc:
                unanswered = True
                logger.warning("Subdomain takeover not checked: DNS did not answer", host=host, error=str(exc))
                _SILENT[host] = _SILENT.get(host, 0) + 1
                if _SILENT[host] < _MAX_SILENT:     # not looked at yet, but not on every endpoint
                    _CHECKED.discard(host)
                continue
            if finding:
                findings.append(finding)
        if unanswered and not findings and target.only_attack_types:
            # An error, not an empty result: a retest must not read this as "fixed".
            raise DnsUnavailableError("the DNS server did not answer")
        return findings

    async def _check(self, host: str, target: "CheckTarget",
                     client: "httpx.AsyncClient") -> Optional[AgentFinding]:
        chain, missing = await asyncio.to_thread(alias_chain, host)
        if not chain:
            return None
        end = chain[-1]
        provider = next((p for p in _PROVIDERS if p.alias.search(end)), None)
        if missing:
            if provider is not None and provider.free_when_missing:
                return self._finding(host, chain, f"DNS says that {end} does not exist, and {provider.name} "
                                                  "gives such names to whoever asks first.", None)
            if provider is None and await asyncio.to_thread(_domain_is_unregistered, end):
                domain = ".".join(end.split(".")[-2:])
                return self._finding(host, chain, f"The domain {domain} is not registered: whoever "
                                                  "registers it controls this name.", None)
            return None
        if provider is None or not provider.says_unclaimed:
            return None
        for scheme in ("https", "http"):
            answer = await _send(client, "GET", f"{scheme}://{host}/", {"accept": "text/html"}, None)
            if answer is not None and answer.status_code >= 400 and provider.says_unclaimed in answer.text[:200_000]:
                return self._finding(host, chain, f"{provider.name} answers for this name that nobody holds it: "
                                                  f"\"{provider.says_unclaimed}\"", answer)
        return None

    def _finding(self, host: str, chain: List[str], reason: str,
                 answer: Optional["httpx.Response"]) -> AgentFinding:
        raw_request, raw_response = _fmt_http_pair(answer) if answer is not None else ("", "")
        log_event("agent", "finding", f"Subdomain takeover possible: {host}",
                  url=f"https://{host}/", finding="Subdomain Takeover", source="agent")
        return AgentFinding(
            title=f"Subdomain Takeover Possible: {host}",
            severity="high",
            cwe="CWE-350",
            attack_type=self.attack_type,
            evidence=(f"DNS: {' -> '.join([host, *chain])}\n{reason}\n\n"
                      "Frieren did not claim the name. To confirm, the owner can check the account at the "
                      "provider, or remove the DNS record if the service is gone."),
            payload="",
            parameter=host,
            url=f"https://{host}/",
            request_method="GET",
            bypass_validation=True,
            proof_level=2,
            proof_step="unclaimed name observed",
            probe_request=raw_request,
            probe_response=raw_response[:2000],
            reasoning="Remove the DNS record, or claim the name at the provider again.",
        )


def _is_public_name(host: str) -> bool:
    if "." not in host or host.endswith((".localhost", ".local", ".internal", ".test", ".invalid", ".example")):
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return True


Coordinator.register(SubdomainTakeoverAgent)
