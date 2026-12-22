"""DOM clobbering agent: page scripts that read a global an HTML element can replace.

``let cfg = window.appConfig || {}`` looks safe, but a named element such as
``<a id=appConfig>`` becomes ``window.appConfig``. If the script then loads
``cfg.cdn + '/app.js'``, plain HTML without any script is enough to run one, even where a
sanitiser removes scripts.

1. Read the page and its same-origin scripts for globals with a fallback. No match, no browser.
2. Load the page in a browser with named anchors for those globals added at the top of the
   body. The change is made in Frieren's browser only: nothing is sent to the target.
3. Proof: the page's own script asks for a URL that only the added anchors contain. A
   content security policy that blocks it means no finding.

The finding is a gadget: it needs a place that accepts HTML to become an attack.
"""

from __future__ import annotations

import html
import re
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlsplit

from dast.ai.agent_base import AgentFinding, VulnAgent
from dast.ai.coordinator import Coordinator
from dast.browser.launch import launch_chromium
from dast.proxy.internal_auth import browser_proxy_server
from dast.proxy.plugin_manager import log_event
from dast.scanners.active_checks import _fmt_http_pair, _send
from dast.utils.html_tags import open_tags, script_elements
from dast.utils.logger import get_logger

if TYPE_CHECKING:
    import httpx
    from dast.scanners.active_checks import CheckTarget
    from dast.scanners.collaborator import CollaboratorService

logger = get_logger(__name__)

CANARY_HOST = "zqdast-clobber.invalid"      # .invalid never resolves (RFC 2606)
_MAX_SCRIPTS = 6
_MAX_SCRIPT_CHARS = 1_000_000
_MAX_NAMES = 12
_MAX_PROPERTIES = 20
_LOAD_TIMEOUT_MS = 10_000
_SETTLE_MS = 1_000

_NAME = r"[A-Za-z_$][\w$]*"
_SRC_RE = re.compile(r"\bsrc\s*=\s*[\"']?([^\"'\s>]+)", re.IGNORECASE)
# window.NAME || ...   with the variable that receives it, when there is one.
_FALLBACK_RE = re.compile(
    rf"(?:(?<![\w$.])({_NAME})\s*=\s*)?\b(?:window|self|globalThis)\.({_NAME})\s*(?:\|\||\?\?)")
# var NAME = NAME || ...   at the top level of a script reads the same global.
_SELF_FALLBACK_RE = re.compile(rf"\bvar\s+({_NAME})\s*=\s*\1\s*\|\|")
# NAME.PROPERTY, also for each step of a.b.c.
_READ_RE = re.compile(rf"(?<![\w$])({_NAME})(?=\.({_NAME}))")

_SCANNED: Set[Tuple[str, str]] = set()      # (origin, page signature) already loaded once


def reset() -> None:
    _SCANNED.clear()


def clobberable_globals(script: str) -> Dict[str, Set[str]]:
    """{global: properties read from it}. An empty set means it is used as a whole."""
    found: Dict[str, Set[str]] = {}
    pairs = [(m[1], m[2]) for m in _FALLBACK_RE.finditer(script)]
    pairs += [(m[1], m[1]) for m in _SELF_FALLBACK_RE.finditer(script)]
    readers: Dict[str, Set[str]] = {}       # variable -> the globals it may hold
    for alias, name in pairs:
        if name not in found and len(found) >= _MAX_NAMES:
            continue
        found.setdefault(name, set())
        for reader in {alias, name} - {None}:
            readers.setdefault(reader, set()).add(name)
    # One pass for all of them: a bundle can have thousands of fallbacks.
    for match in _READ_RE.finditer(script) if found else ():
        for name in readers.get(match[1], ()):
            if len(found[name]) < _MAX_PROPERTIES:
                found[name].add(match[2])
    return found


def clobbering_html(names: Dict[str, Set[str]]) -> str:
    """Anchors that turn into the globals. An anchor used as text gives its URL."""
    parts = []
    for name, properties in names.items():
        ident = html.escape(name, quote=True)
        if not properties:
            parts.append(f'<a id="{ident}" href="https://{CANARY_HOST}/{ident}/-/"></a>')
            continue
        parts.append(f'<a id="{ident}"></a>')
        parts += [f'<a id="{ident}" name="{html.escape(prop, quote=True)}" '
                  f'href="https://{CANARY_HOST}/{ident}/{html.escape(prop, quote=True)}/"></a>'
                  for prop in sorted(properties)]
    return f'<div hidden>{"".join(parts)}</div>'


def add_to_body(page: str, extra: str) -> str:
    _, at = next(open_tags(page, "body"), ("", 0))
    return page[:at] + extra + page[at:]


async def requests_from_clobbered_page(
    url: str, names: Dict[str, Set[str]], headers: Dict[str, str], proxy: Optional[Dict[str, str]],
) -> List[Tuple[str, str]]:
    """(resource type, URL) of each request the page's scripts made to the canary host."""
    from playwright.async_api import async_playwright

    seen: List[Tuple[str, str]] = []
    extra = clobbering_html(names)

    async def handle(route: Any) -> None:
        request = route.request
        if urlsplit(request.url).hostname == CANARY_HOST:
            seen.append((request.resource_type, request.url))
            await route.abort()
        elif request.is_navigation_request() and request.frame.parent_frame is None:
            answer = await route.fetch(max_redirects=0)
            page_html = add_to_body(await answer.text(), extra)
            await route.fulfill(response=answer, body=page_html)
        else:
            await route.continue_()

    async with async_playwright() as playwright:
        browser = await launch_chromium(playwright.chromium, headless=True, **({"proxy": proxy} if proxy else {}))
        try:
            context = await browser.new_context(
                ignore_https_errors=True, service_workers="block",
                extra_http_headers={"x-dast-source": "agent"} if proxy else {})
            cookies = [{"name": k.strip(), "value": v.strip(), "url": url}
                       for k, _, v in (c.partition("=") for c in headers.get("cookie", "").split(";")) if k.strip()]
            if cookies:
                await context.add_cookies(cookies)
            await context.route("**/*", handle)
            page = await context.new_page()
            await page.goto(url, wait_until="load", timeout=_LOAD_TIMEOUT_MS)
            await page.wait_for_timeout(_SETTLE_MS)
        except Exception as exc:  # noqa: BLE001 — what was seen before a failed load still counts
            logger.debug("DOM clobbering page load failed", url=url, error=str(exc)[:200])
        finally:
            await browser.close()
    return seen


class DomClobberingAgent(VulnAgent):
    name = "DOM Clobbering Agent"
    attack_type = "dom_clobbering"
    description = (
        "DOM clobbering: a page script takes a URL from a global that a named HTML "
        "element can replace, proven in a browser"
    )
    accepts_proxy_port = True

    def __init__(self, proxy_port: Optional[int] = 8080) -> None:
        super().__init__()
        self._proxy_port = proxy_port

    async def run(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        collaborator: Optional["CollaboratorService"] = None,
    ) -> List[AgentFinding]:
        headers = {k.lower(): v for k, v in (target.headers or {}).items()}
        if target.method != "GET" or "text/html" not in headers.get("accept", "text/html"):
            return []
        page = await _send(client, "GET", target.url, target.headers, None)
        if page is None or page.status_code != 200 \
                or "html" not in page.headers.get("content-type", "").lower():
            return []

        names = await self._globals(target, client, page.text)
        if not names:
            return []
        origin = "{0.scheme}://{0.netloc}".format(urlsplit(target.url))
        key = (origin, repr(sorted((k, sorted(v)) for k, v in names.items())))
        if key in _SCANNED and not target.only_attack_types:  # a retest always looks again
            return []
        _SCANNED.add(key)

        proxy = {"server": browser_proxy_server(self._proxy_port)} if self._proxy_port else None
        try:
            seen = await requests_from_clobbered_page(target.url, names, headers, proxy)
        except Exception as exc:  # noqa: BLE001 — no browser on this machine: not tested
            logger.warning("DOM clobbering check needs a browser", error=str(exc)[:200])
            return []
        return [self._finding(target, page, seen)] if seen else []

    async def _globals(self, target: "CheckTarget", client: "httpx.AsyncClient",
                       page: str) -> Dict[str, Set[str]]:
        host, scripts, sources = urlsplit(target.url).netloc, [], []
        for attributes, inline in script_elements(page):
            source = _SRC_RE.search(attributes)
            if source:
                sources.append(urljoin(target.url, html.unescape(source[1])))
            else:
                scripts.append(inline)
        for source in [s for s in dict.fromkeys(sources) if urlsplit(s).netloc == host][:_MAX_SCRIPTS]:
            answer = await _send(client, "GET", source, target.headers, None)
            if answer is not None and answer.status_code == 200:
                scripts.append(answer.text[:_MAX_SCRIPT_CHARS])
        # Joined: a global may be set in one script and read in another.
        return clobberable_globals("\n;\n".join(scripts)) if scripts else {}

    def _finding(self, target: "CheckTarget", page: "httpx.Response",
                 seen: List[Tuple[str, str]]) -> AgentFinding:
        kind, url = next((s for s in seen if s[0] == "script"), seen[0])
        name, prop = (urlsplit(url).path.strip("/").split("/") + ["-", "-"])[:2]
        used = f"window.{name}" + ("" if prop == "-" else f".{prop}")
        runs_script = kind == "script"
        raw_request, raw_response = _fmt_http_pair(page)
        log_event("agent", "finding", f"DOM clobbering of {used} on {target.url}",
                  url=target.url, finding="DOM Clobbering", source="agent")
        element = clobbering_html({name: set() if prop == "-" else {prop}})
        return AgentFinding(
            title=f"DOM Clobbering of '{used}'" + (" Loads a Script" if runs_script else ""),
            severity="medium" if runs_script else "low",
            cwe="CWE-79",
            attack_type=self.attack_type,
            evidence=(
                f"In a browser, the page's own code requested {url} ({kind}) after this HTML was added "
                f"to the page, with no script in it:\n{element}\n\nThe value comes from {used}, which a "
                "named element replaces. To become an attack it needs a place in the application that "
                "accepts HTML, sanitised or not."),
            payload=element,
            parameter=used,
            url=target.url,
            request_method="GET",
            bypass_validation=True,
            browser_confirmed=True,
            browser_confirm_reason="confirmed",
            proof_level=3,
            proof_step="request seen in the browser",
            probe_request=raw_request,
            probe_response=raw_response[:2000],
            reasoning="Read configuration from a const, or check the type of the global before use, "
                      "and make the sanitiser remove id and name attributes.",
        )


Coordinator.register(DomClobberingAgent)
