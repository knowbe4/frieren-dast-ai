"""Subdomain takeover agent against a DNS zone and providers defined in the test."""

import asyncio
from types import SimpleNamespace
from unittest.mock import patch

import dns.resolver
import httpx
import pytest

from dast.agents import subdomain_takeover_agent as st
from dast.scanners.active_checks import CheckTarget

ZONE = {
    # name -> alias, or an address
    "app.shop.com": "203.0.113.5",
    "docs.shop.com": "shop.github.io", "shop.github.io": "203.0.113.6",
    "old.shop.com": "shop-old.azurewebsites.net",
    "live.shop.com": "shop-live.azurewebsites.net", "shop-live.azurewebsites.net": "203.0.113.7",
    "cdn.shop.com": "edge.expired-vendor.com",
    "gone.shop.com": "nothing.partner.com", "partner.com": "203.0.113.8",
    "uk.shop.com": "gone.vendor.co.uk", "co.uk": "203.0.113.9",
    "loop.shop.com": "loop2.shop.com", "loop2.shop.com": "loop.shop.com",
    "slow.shop.com": TimeoutError,
}
UNCLAIMED = (404, "<h1>404</h1><p>There isn't a GitHub Pages site here.</p>")


def resolve(name, record, **_options):
    value = ZONE.get(name)
    if value is TimeoutError:
        raise dns.resolver.LifetimeTimeout(timeout=1, errors=[])
    if value is None:
        raise dns.resolver.NXDOMAIN
    is_alias = not value[0].isdigit()
    if record == "CNAME" and is_alias:
        return [SimpleNamespace(target=value + ".")]
    if record == "A" and not is_alias:
        return [value]
    raise dns.resolver.NoAnswer


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.setattr(dns.resolver, "resolve", resolve)
    st.reset()
    yield
    st.reset()


def scan(host, related=(), page=(200, "Welcome"), only=None, asked=None):
    async def send(_client, method, url, headers, body, **_kwargs):
        if asked is not None:
            asked.append(url)
        return httpx.Response(page[0], text=page[1], request=httpx.Request(method, url))
    target = CheckTarget(method="GET", url=f"https://{host}/", headers={"cookie": "sid=1"}, body=None, params=[],
                         related_hosts=list(related), only_attack_types=only)
    with patch.object(st, "_send", new=send):
        return asyncio.run(st.SubdomainTakeoverAgent().run(target, None))


def test_name_unclaimed_at_the_provider() -> None:
    found = scan("docs.shop.com", page=UNCLAIMED)
    assert len(found) == 1
    assert (found[0].parameter, found[0].proof_level, found[0].severity) == ("docs.shop.com", 2, "high")
    assert "docs.shop.com -> shop.github.io" in found[0].evidence and "did not claim" in found[0].evidence
    assert "sid=1" not in found[0].probe_request      # the session is not sent to the provider


@pytest.mark.parametrize("host,says", [("old.shop.com", "Azure"), ("cdn.shop.com", "expired-vendor.com is not registered")])
def test_alias_to_a_name_that_does_not_exist(host, says) -> None:
    asked: list = []
    found = scan(host, asked=asked)
    assert len(found) == 1 and says in found[0].evidence
    assert asked == []                                  # DNS alone decides


@pytest.mark.parametrize("host,page", [
    ("docs.shop.com", (200, "Our documentation")),
    ("docs.shop.com", (200, "How to fix: There isn't a GitHub Pages site here.")),   # an article
    ("app.shop.com", UNCLAIMED),                                                       # text without an alias
    ("live.shop.com", (404, "Not found")),
    ("gone.shop.com", (404, "")),                                                      # the domain has an owner
    ("uk.shop.com", (404, "")),
    ("loop.shop.com", (200, "")),
    ("127.0.0.1", UNCLAIMED), ("localhost", UNCLAIMED),
])
def test_names_in_use_or_owned_are_clean(host, page) -> None:
    assert scan(host, page=page) == []


def test_silent_dns_is_an_error_not_a_clean_result() -> None:
    with pytest.raises(st.DnsUnavailableError):
        scan("slow.shop.com", only=["subdomain_takeover"])
    assert len(scan("app.shop.com", related=["slow.shop.com", "old.shop.com"])) == 1


def test_silent_dns_is_not_asked_again_on_every_endpoint(monkeypatch) -> None:
    asked = []
    monkeypatch.setattr(st, "alias_chain", lambda host: asked.append(host) or st._query(host, "CNAME"))
    for _ in range(5):
        assert scan("slow.shop.com") == []
    assert len(asked) == 2


def test_each_host_is_looked_at_once_and_again_for_a_retest() -> None:
    assert len(scan("app.shop.com", related=["old.shop.com"])) == 1
    assert scan("app.shop.com", related=["old.shop.com"]) == []
    assert len(scan("app.shop.com", related=["old.shop.com"], only=["subdomain_takeover"])) == 1


def test_related_hosts_are_only_those_in_scope() -> None:
    entry = SimpleNamespace(
        host="app.shop.com",
        response_headers={"Content-Security-Policy": "script-src 'self' cdn.shop.com https://old.shop.com"},
        response_body=b'<img src="//docs.shop.com/a.png"><a href="https://github.com/x">x</a>'
                      b'<a href="https://app.shop.com/">home</a>')
    hosts = st.related_hosts(entry, lambda url: ".shop.com/" in url)
    assert sorted(hosts) == ["cdn.shop.com", "docs.shop.com", "old.shop.com"]
    assert st.related_hosts(SimpleNamespace(host="x", response_headers=None, response_body=None), lambda u: True) == []
