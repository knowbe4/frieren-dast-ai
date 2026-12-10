"""
Passive JS Route & Source Map Extractor plugin.

Deterministically mines JavaScript bundles and source maps already flowing
through the MITM proxy — zero extra HTTP requests, zero LLM calls — to surface
undiscovered API endpoints (``fetch``, ``axios``, ``/api/...``, ``/rest/...``,
``/graphql``, ``/admin/...``) and ``//# sourceMappingURL=...`` references into
the sitemap and scan suggestions (``record_discovery_hit``), and deterministically
reports exposed ``.js.map`` files (CWE-540).
"""

from __future__ import annotations

import json
import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from dast.proxy.plugin_base import ProxyPlugin
from dast.proxy.suggestions import record_discovery_hit
from dast.utils.logger import get_logger

logger = get_logger(__name__)

_MAX_SCAN_BYTES = 512 * 1024
_MAX_ROUTES_PER_BUNDLE = 30
_SYNTHETIC_SOURCES = frozenset({"agent", "passive", "discovery"})

# Source map directive at end of JS bundles: `//# sourceMappingURL=main.js.map`
_SOURCEMAP_RE = re.compile(
    r"//[#@]\s*sourceMappingURL\s*=\s*([^\s'\"<>]+)",
    re.IGNORECASE,
)

# Explicit HTTP client calls with method hints:
#   axios.post("/api/orders", ...)  |  axios.get(`/rest/users/${id}`)
_AXIOS_RE = re.compile(
    r"\baxios\.(get|post|put|patch|delete)\s*\(\s*(['\"`])(/[^'\"`\s<>]{2,160})\2",
    re.IGNORECASE,
)

# fetch("/api/items", { method: "POST" }) or fetch(`/rest/basket/${id}`)
_FETCH_RE = re.compile(
    r"\bfetch\s*\(\s*(['\"`])(/[^'\"`\s<>]{2,160})\1"
    r"(?:\s*,\s*\{[^}]{0,200}?\bmethod\s*:\s*['\"](GET|POST|PUT|PATCH|DELETE)['\"])?",
    re.IGNORECASE,
)

# High-signal API route literals inside JS strings / template literals.
_API_LITERAL_RE = re.compile(
    r"(['\"`])("
    r"/(?:api|rest|graphql|v[1-9]|admin|internal|auth|oauth|users?|orders?|account|basket|reviews?)"
    r"(?:/[a-zA-Z0-9_.:${}-]+){0,6}"
    r")\1",
    re.IGNORECASE,
)

# Normalize JS template interpolations `${expr}` and Express/Angular `:param`
# segments into clean placeholder tokens so routes deduplicate sensibly.
_TEMPLATE_EXPR_RE = re.compile(r"\$\{[^}]{1,60}\}")
_COLON_PARAM_RE = re.compile(r"/:([a-zA-Z_][a-zA-Z0-9_]*)")

# Static asset suffixes/prefixes that are never API routes.
_STATIC_EXT_RE = re.compile(
    r"\.(?:png|jpe?g|gif|svg|webp|ico|css|scss|less|woff2?|ttf|eot|otf|mp4|mp3|pdf|zip|html?)$",
    re.IGNORECASE,
)
_STATIC_PREFIX_RE = re.compile(r"^/(?:assets|static|public|img|images|fonts|media)/", re.IGNORECASE)


def _normalize_route_path(raw_path: str) -> Optional[str]:
    """Clean and validate a candidate path extracted from JS source."""
    path = (raw_path or "").strip()
    if not path.startswith("/") or path.startswith("//"):
        return None
    # Strip query/fragment while keeping path structure
    path = path.split("?", 1)[0].split("#", 1)[0]
    path = _TEMPLATE_EXPR_RE.sub("{id}", path)
    path = _COLON_PARAM_RE.sub(r"/{\1}", path)
    # Collapse duplicate slashes
    path = re.sub(r"/{2,}", "/", path)
    if len(path) < 2 or len(path) > 160:
        return None
    if _STATIC_PREFIX_RE.search(path) or _STATIC_EXT_RE.search(path):
        return None
    if path.endswith(".js") or path.endswith(".mjs"):
        return None
    # Reject obvious non-paths containing quotes/spaces/brackets from minified code
    if any(ch in path for ch in (" ", "\t", "\n", "\\", "(", ")", "<", ">", ",")):
        return None
    return path


def extract_js_routes(js_text: str) -> List[Tuple[str, str]]:
    """Deterministically extract ``(METHOD, path)`` pairs from JavaScript text.

    Explicit ``axios.<method>()`` and ``fetch()`` calls take precedence so their
    HTTP method is preserved when the same path also matches a generic string
    literal. Bounded to ``_MAX_ROUTES_PER_BUNDLE`` unique paths.
    """
    if not js_text:
        return []
    sample = js_text[:_MAX_SCAN_BYTES]
    # path -> method (prefer explicit non-GET method when seen)
    by_path: Dict[str, str] = {}

    def _record(method: str, raw_path: str) -> None:
        norm = _normalize_route_path(raw_path)
        if not norm:
            return
        m = method.upper()
        existing = by_path.get(norm)
        if existing is None:
            if len(by_path) < _MAX_ROUTES_PER_BUNDLE:
                by_path[norm] = m
        elif existing == "GET" and m != "GET":
            by_path[norm] = m

    for m in _AXIOS_RE.finditer(sample):
        _record(m.group(1), m.group(3))

    for m in _FETCH_RE.finditer(sample):
        _record(m.group(3) or "GET", m.group(2))

    for m in _API_LITERAL_RE.finditer(sample):
        _record("GET", m.group(2))

    return [(method, path) for path, method in by_path.items()]


def extract_sourcemap_urls(js_text: str, entry_url: str) -> List[str]:
    """Resolve non-data ``sourceMappingURL`` references against ``entry_url``."""
    if not js_text:
        return []
    # Directives normally live near the end of the bundle; scan head + tail.
    tail = js_text[-8192:] if len(js_text) > 8192 else js_text
    urls: List[str] = []
    seen = set()
    for m in _SOURCEMAP_RE.finditer(tail):
        ref = m.group(1).strip()
        if not ref or ref.lower().startswith("data:"):
            continue
        resolved = urljoin(entry_url, ref)
        parsed = urlparse(resolved)
        if parsed.scheme in ("http", "https") and resolved not in seen:
            seen.add(resolved)
            urls.append(resolved)
    return urls


def _check_exposed_sourcemap(entry, store) -> bool:
    """When the intercepted response itself IS a 200 `.js.map` file containing
    valid source map metadata, record a deterministic low finding (CWE-540)."""
    path_l = (getattr(entry, "path", "") or "").lower()
    if not path_l.endswith(".js.map") or getattr(entry, "response_status", None) != 200:
        return False
    raw = getattr(entry, "response_body", None)
    if not raw:
        return False
    try:
        data = json.loads(raw[:_MAX_SCAN_BYTES].decode("utf-8", errors="replace"))
    except (ValueError, TypeError):
        return False
    if not isinstance(data, dict):
        return False
    sources = data.get("sources")
    mappings = data.get("mappings")
    if not isinstance(sources, list) or not sources or not isinstance(mappings, str):
        return False

    sample_sources = [str(s) for s in sources[:15]]
    store.add_finding(
        entry.id,
        {
            "title": f"JavaScript Source Map Exposed ({len(sources)} source files)",
            "severity": "low",
            "cwe": "CWE-540",
            "attack_type": "passive",
            "rule_id": "js-sourcemap-exposed",
            "evidence": (
                f"GET {entry.path} returned a valid JavaScript source map exposing "
                f"{len(sources)} original source file(s): {', '.join(sample_sources[:8])}"
            ),
            "confirmed": True,
            "validated_by": ["passive"],
        },
        "vulnerable",
    )
    return True


class JsRouteExtractorPlugin(ProxyPlugin):
    name = "js-route-extractor"
    description = (
        "Passively extracts API routes and source map references from JavaScript "
        "bundles into the sitemap and scan suggestions (deterministic, zero requests)"
    )
    version = "1.0.0"
    author = "Frieren DAST-AI"
    enabled = True

    async def on_entry(self, entry, store) -> None:
        if getattr(entry, "response_status", None) is None or getattr(entry, "method", "") == "CONNECT":
            return
        if getattr(entry, "source", "proxy") in _SYNTHETIC_SOURCES:
            return

        # 1. Exposed `.js.map` file itself -> deterministic CWE-540 finding.
        if _check_exposed_sourcemap(entry, store):
            return

        # 2. JavaScript bundle -> passive route + sourceMappingURL extraction.
        ct = (getattr(entry, "content_type", "") or "").lower()
        path_l = (getattr(entry, "path", "") or "").lower()
        if "javascript" not in ct and not path_l.endswith((".js", ".mjs")):
            return
        raw = getattr(entry, "response_body", None)
        if not raw:
            return

        try:
            body = raw[:_MAX_SCAN_BYTES].decode("utf-8", errors="replace")
        except Exception:
            return

        parsed_entry = urlparse(entry.url)
        origin = f"{parsed_entry.scheme}://{parsed_entry.netloc}"
        settings = getattr(store, "_settings", None)
        seen_set = getattr(store, "_js_routes_seen", None)
        if seen_set is None:
            seen_set = set()
            setattr(store, "_js_routes_seen", seen_set)

        req_headers = dict(getattr(entry, "request_headers", None) or {})

        # 2a. Source map references
        for map_url in extract_sourcemap_urls(body, entry.url):
            map_parsed = urlparse(map_url)
            # Same-origin only: the discovery entry inherits this request's
            # Cookie/Authorization, so a foreign sourceMappingURL would make
            # scan-all replay the app's credentials to a third-party host.
            if (map_parsed.scheme, map_parsed.netloc) != (parsed_entry.scheme, parsed_entry.netloc):
                continue
            if settings is not None and not settings.is_in_scope(map_url):
                continue
            dedup_key = (map_parsed.netloc, "GET", map_parsed.path)
            if dedup_key in seen_set:
                continue
            seen_set.add(dedup_key)
            record_discovery_hit(
                store,
                {
                    "url": map_url,
                    "path": map_parsed.path or "/",
                    "method": "GET",
                    "status": 0,
                    "content_type": "application/json",
                    "kind": "sourcemap",
                    "length": 0,
                },
                headers=req_headers,
            )

        # 2b. API routes extracted from JS source
        for method, route_path in extract_js_routes(body):
            full_url = f"{origin}{route_path}"
            if settings is not None and not settings.is_in_scope(full_url):
                continue
            dedup_key = (parsed_entry.netloc, method, route_path)
            if dedup_key in seen_set:
                continue
            seen_set.add(dedup_key)
            kind = "graphql" if "graphql" in route_path.lower() else "js-route"
            record_discovery_hit(
                store,
                {
                    "url": full_url,
                    "path": route_path,
                    "method": method,
                    "status": 0,
                    "content_type": "",
                    "kind": kind,
                    "length": 0,
                },
                headers=req_headers,
            )
