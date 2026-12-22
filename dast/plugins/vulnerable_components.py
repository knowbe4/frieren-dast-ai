"""
Vulnerable components plugin: JavaScript libraries with published vulnerabilities.

Reads the library name and version from script addresses and from the banner at the top of
a script, then asks the public OSV database (https://osv.dev) which advisories cover that
version.

Off by default: a lookup sends the library name and version to osv.dev, a third party.
Nothing about the target is sent, and each version is asked once per run.

Server banners (nginx, Apache, PHP) are left out on purpose. Distributions fix old versions
without changing the number, so the banner says little about what is vulnerable.

A finding says that the version is listed, not that the flaw can be reached.
"""

from __future__ import annotations

import asyncio
import html
import re
import time
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Set, Tuple

import httpx

from dast.proxy.plugin_base import SYNTHETIC_SOURCES, ProxyPlugin
from dast.utils.html_tags import open_tags
from dast.utils.logger import get_logger

if TYPE_CHECKING:
    from dast.proxy.session_store import ProxyEntry, SessionStore

logger = get_logger(__name__)

OSV_URL = "https://api.osv.dev/v1/query"
_TIMEOUT_S = 10.0
_BANNER_CHARS = 1_500
_MAX_PAGE = 500_000
_MAX_LISTED = 8
_RETRY_AFTER_S = 300.0      # after a failed lookup, so a dead link does not slow every page

# npm package -> the words its files and banners use, when they differ.
_LIBRARIES: Dict[str, Tuple[str, ...]] = {
    "jquery": (), "jquery-ui": ("jquery ui",), "jquery-validation": ("jquery validation plugin", "jquery.validate"),
    "jquery-migrate": ("jquery migrate",), "bootstrap": (), "bootstrap-select": (), "bootstrap-table": (),
    "angular": ("angularjs", "angular.js"), "lodash": (), "underscore": ("underscore.js",), "moment": ("moment.js",),
    "vue": ("vue.js",), "handlebars": ("handlebars.js",), "dompurify": (), "axios": (), "marked": (),
    "mustache": ("mustache.js",), "knockout": ("knockout javascript library",), "ember-source": ("ember",),
    "backbone": ("backbone.js",), "tinymce": (), "ckeditor4": ("ckeditor",), "select2": (), "highlight.js": ("highlight",),
    "prismjs": ("prism",), "chart.js": (), "datatables.net": ("datatables",), "swiper": (), "showdown": (),
    "summernote": (), "quill": (), "video.js": (), "socket.io-client": ("socket.io",), "next": ("next.js",),
}
_BY_WORD = {word: package for package, words in _LIBRARIES.items() for word in (package, *words)}
_VERSION = r"(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.]+)?)"
_WORDS = "|".join(sorted((re.escape(w) for w in _BY_WORD), key=len, reverse=True))
_SRC_RE = re.compile(r"\bsrc\s*=\s*[\"']?([^\"'\s>]+)", re.IGNORECASE)
_ADDRESS_RES = (
    re.compile(rf"/({_WORDS})@v?{_VERSION}(?=[/?]|$)", re.IGNORECASE),                    # cdn/npm/lodash@4.17.11/
    re.compile(rf"/({_WORDS})/v?{_VERSION}/", re.IGNORECASE),                             # cdn/jquery/1.12.4/
    re.compile(rf"/({_WORDS})[-.]v?{_VERSION}(?=(?:[.-](?:min|slim|bundle|pack))*\.js)", re.IGNORECASE),
)
# A banner starts a comment: "/*! jQuery v1.12.4", " * Bootstrap v3.3.7".
_BANNER_RE = re.compile(rf"(?:/\*[!*]?|^\s*\*|//!?)\s*@?(?:license\s+)?({_WORDS})(?:\s+JavaScript Library)?"
                        rf"\s*[,-]?\s*(?:v|version\s*)?{_VERSION}", re.IGNORECASE | re.MULTILINE)
_ADVISORY_SEVERITY = {"LOW": 1, "MODERATE": 1, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 2}


def _normal(word: str, version: str) -> Tuple[str, str]:
    version = re.sub(r"[.-](?:min|slim|bundle|pack)$", "", version, flags=re.IGNORECASE)
    return _BY_WORD[word.lower()], version if version.count(".") > 1 or "-" in version else f"{version}.0"


def components_in_address(url: str) -> Set[Tuple[str, str]]:
    path = url.split("?", 1)[0].split("#", 1)[0]
    for pattern in _ADDRESS_RES:
        match = pattern.search(path)
        if match:
            return {_normal(match[1], match[2])}
    return set()


def components_in(entry_url: str, content_type: str, body: str) -> Set[Tuple[str, str]]:
    """(npm package, version) seen in one response."""
    if "html" in content_type:
        found: Set[Tuple[str, str]] = set()
        for attributes, _ in open_tags(body[:_MAX_PAGE], "script"):
            source = _SRC_RE.search(attributes)
            if source:
                found |= components_in_address(html.unescape(source[1]))
        return found
    # The banner is the file's own statement; the address is a fallback.
    banner = _BANNER_RE.search(body[:_BANNER_CHARS])
    return {_normal(banner[1], banner[2])} if banner else components_in_address(entry_url)


async def lookup(package: str, version: str) -> Optional[List[Dict[str, Any]]]:
    """Advisories for one version; None when the database did not answer."""
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT_S) as client:
            answer = await client.post(
                OSV_URL, json={"package": {"name": package, "ecosystem": "npm"}, "version": version})
        answer.raise_for_status()
        return [v for v in answer.json().get("vulns") or [] if not v.get("withdrawn")]
    except (httpx.HTTPError, ValueError, AttributeError) as exc:
        logger.warning("Vulnerability database did not answer", package=package, error=str(exc)[:200])
        return None


def _fixed_in(package: str, advisory: Dict[str, Any]) -> List[str]:
    return [event["fixed"] for affected in advisory.get("affected") or []
            if (affected.get("package") or {}).get("name") == package
            for span in affected.get("ranges") or [] for event in span.get("events") or [] if event.get("fixed")]


def finding_for(package: str, version: str, advisories: List[Dict[str, Any]]) -> Dict[str, Any]:
    def grade(advisory: Dict[str, Any]) -> int:
        name = str((advisory.get("database_specific") or {}).get("severity") or "").upper()
        return _ADVISORY_SEVERITY.get(name, 1)

    lines = []
    for advisory in sorted(advisories, key=grade, reverse=True)[:_MAX_LISTED]:
        cve = next((a for a in advisory.get("aliases") or [] if a.startswith("CVE-")), advisory.get("id", "?"))
        fixed = ", ".join(dict.fromkeys(_fixed_in(package, advisory))) or "no fixed version listed"
        lines.append(f"- {cve}: {(advisory.get('summary') or 'no summary')[:160]} (fixed in: {fixed})")
    if len(advisories) > _MAX_LISTED:
        lines.append(f"- and {len(advisories) - _MAX_LISTED} more")
    return {
        "title": f"{package} {version} Has Published Vulnerabilities ({len(advisories)})",
        "severity": "medium" if max(map(grade, advisories)) > 1 else "low",
        "cwe": "CWE-1395",
        "attack_type": "vulnerable_component",
        "evidence": (f"{package} {version} is loaded by this application. Listed by osv.dev:\n"
                     + "\n".join(lines) +
                     "\n\nThe version is listed as vulnerable. Whether the application uses the affected "
                     "function was not tested."),
        "confirmed": False,
        "validated_by": ["pattern"],
    }


class VulnerableComponentsPlugin(ProxyPlugin):
    name        = "vulnerable-components"
    description = ("Reports JavaScript libraries whose version has published vulnerabilities. "
                   "Sends library names and versions, nothing else, to osv.dev")
    version     = "1.0.0"
    author      = "Frieren DAST-AI"
    enabled     = False

    def __init__(self) -> None:
        super().__init__()
        self._answers: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        self._reported: Set[Tuple[str, str, str]] = set()
        self._lock = asyncio.Lock()
        self._ask_again_at = 0.0

    async def on_entry(self, entry: "ProxyEntry", store: "SessionStore") -> None:
        if getattr(entry, "source", "proxy") in SYNTHETIC_SOURCES or not entry.response_body:
            return
        content_type = (entry.content_type or "").lower()
        if "html" not in content_type and "javascript" not in content_type \
                and not entry.path.split("?")[0].endswith(".js"):
            return
        body = entry.response_body[:_MAX_PAGE].decode("utf-8", errors="replace")
        for package, version in sorted(components_in(entry.url, content_type, body)):
            advisories = await self._advisories(package, version)
            key = (entry.host, package, version)
            if advisories and key not in self._reported:
                self._reported.add(key)
                store.add_finding(entry.id, finding_for(package, version, advisories), "safe")

    async def _advisories(self, package: str, version: str) -> List[Dict[str, Any]]:
        async with self._lock:      # one page often loads the same library many times
            if (package, version) not in self._answers:
                if time.monotonic() < self._ask_again_at:
                    return []
                answer = await lookup(package, version)
                if answer is None:
                    self._ask_again_at = time.monotonic() + _RETRY_AFTER_S
                    return []
                self._answers[package, version] = answer
            return self._answers[package, version]
