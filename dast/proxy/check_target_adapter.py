"""
CheckTarget adapter — converts an intercepted ProxyEntry into the CheckTarget
the active scanner consumes.

This is the pure request-shaping layer between the proxy session and the scan
pipeline: it extracts fuzzable parameters (query string, JSON/form body,
multipart file parts, GraphQL variables, import hints), skips
session-destructive paths, and enriches the target with the four intelligence
layers (service graph, discovery, app profile, threat model, code hints) when a
SessionStore is available. It holds no scan state and sends no requests.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Optional

from dast.discovery.backend_selector import path_selectors
from dast.utils.destructive_paths import destructive_segment
from dast.utils.logger import get_logger

if TYPE_CHECKING:
    from dast.proxy.session_store import ProxyEntry

logger = get_logger(__name__)



# Route tokens that are structural, never values — skip so we do not fuzz them.
_STATIC_PATH_SEGMENTS = frozenset({"api", "rest", "graphql", "www", "v"})
_PATH_VERSION_RE = re.compile(r"^v\d+$", re.IGNORECASE)          # v1, v2, ... route version
_PATH_NUMERIC_RE = re.compile(r"^\d+$")                          # numeric id: /orders/42
_PATH_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
_PATH_HEX_RE = re.compile(r"^[0-9a-f]{8,}$", re.IGNORECASE)      # hex id / hash
# Alphanumeric identifier carrying at least one digit (e.g. name1, user42). A
# digit is the low-false-positive signal that a token is a value, not a static
# route word; pure-alpha ids (/users/john) are a known, accepted miss.
_PATH_ALNUM_WITH_DIGIT_RE = re.compile(r"^(?=[^\s]*\d)[A-Za-z0-9._~-]+$")


def _is_value_like_path_segment(segment: str) -> bool:
    """Whether a URL path segment looks like an injectable value, not a route token.

    Conservative on purpose (the CLAUDE.md low-false-positive bar): only numeric
    IDs, UUID/hex identifiers, and alphanumeric tokens carrying a digit qualify.
    File-like segments (a dot, e.g. include.php) and known static route tokens are
    excluded so we never fuzz structural path components."""
    if not segment or "." in segment:
        return False
    if segment.lower() in _STATIC_PATH_SEGMENTS or _PATH_VERSION_RE.match(segment):
        return False
    if _PATH_NUMERIC_RE.match(segment) or _PATH_UUID_RE.match(segment) or _PATH_HEX_RE.match(segment):
        return True
    return bool(_PATH_ALNUM_WITH_DIGIT_RE.match(segment))


# Request headers that are commonly attacker-influenced and reflected/trusted by
# the application (SQLi/XSS/SSTI/CMDi via a header). Fuzzing these turns headers
# into first-class injection entrypoints. Kept as a curated allowlist so scans
# don't explode across every incidental header; custom X-* headers seen on the
# request are added on top of this list.
_FUZZABLE_HEADERS = frozenset({
    "user-agent",
    "referer",
    "origin",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-url",
    "x-real-ip",
    "x-client-ip",
    "x-originating-ip",
    "true-client-ip",
    "forwarded",
    "accept-language",
    "x-api-version",
})

# Headers that must never be fuzzed: structural/transport headers (fuzzing them
# corrupts the request), auth headers (fuzzing them destroys the session), and
# Cookie (handled separately, one param per cookie).
_NEVER_FUZZ_HEADERS = frozenset({
    "host", "content-length", "content-type", "connection", "accept-encoding",
    "transfer-encoding", "upgrade", "te", "keep-alive", "cookie", "authorization",
    "proxy-authorization", "range", "if-match", "if-none-match",
    "if-modified-since", "if-unmodified-since", "sec-fetch-mode",
    "sec-fetch-site", "sec-fetch-dest", "sec-fetch-user", "sec-ch-ua",
    "sec-ch-ua-mobile", "sec-ch-ua-platform",
})

# Cookie names that carry the session/auth state — fuzzing them just logs the
# scanner out, so they are skipped. Preference/tracking cookies are fair game.
_SESSION_COOKIE_NAMES = frozenset({
    "session", "sessionid", "session_id", "sid", "phpsessid", "jsessionid",
    "asp.net_sessionid", "aspsessionid", "connect.sid", "csrf", "csrftoken",
    "csrf_token", "xsrf-token", "_csrf", "auth", "token", "access_token",
    "refresh_token", "jwt", "remember_token",
})

# Caps so a header-heavy request cannot explode the fuzz surface.
_MAX_HEADER_PARAMS = 12
_MAX_COOKIE_PARAMS = 12


_BUTTON_NAMES = frozenset({"submit", "button", "commit"})


def _is_submit_button(param: dict) -> bool:
    """A form's button (``Submit=Submit``, ``btnLogin=Login``) rather than a field the
    user fills in. Only used to order the parameters; a button is still tested."""
    name = str(param.get("name") or "").strip().lower()
    value = str(param.get("value") or "").strip().lower()
    return bool(name) and (name in _BUTTON_NAMES or name == value or name.startswith("btn"))


def _extract_header_cookie_params(entry: "ProxyEntry") -> list:
    """
    Extract header and cookie injection entrypoints from a request.

    The data's input point is not always a query/body parameter: apps trust
    headers (User-Agent, Referer, X-Forwarded-For) and cookie values and pass
    them unsanitised into SQL, templates, logs or the response. This returns
    ``location="header"`` / ``location="cookie"`` params so the agents fuzz them
    like any other entrypoint. Structural/auth headers and session cookies are
    skipped (fuzzing them corrupts the request or ends the session).
    """
    from dast.scanners.control_cookies import is_control_cookie

    extra_params: list = []

    header_count = 0
    for header_name, header_value in entry.request_headers.items():
        if header_count >= _MAX_HEADER_PARAMS:
            break
        lowered = header_name.lower()
        if lowered in _NEVER_FUZZ_HEADERS:
            continue
        is_custom_x = lowered.startswith("x-") and lowered not in _FUZZABLE_HEADERS
        if lowered not in _FUZZABLE_HEADERS and not is_custom_x:
            continue
        extra_params.append({"name": header_name, "location": "header", "value": header_value})
        header_count += 1

    cookie_header = ""
    for header_name, header_value in entry.request_headers.items():
        if header_name.lower() == "cookie":
            cookie_header = header_value
            break
    if cookie_header:
        cookie_count = 0
        for part in cookie_header.split(";"):
            if cookie_count >= _MAX_COOKIE_PARAMS:
                break
            part = part.strip()
            if not part or "=" not in part:
                continue
            cookie_name, _, cookie_value = part.partition("=")
            cookie_name = cookie_name.strip()
            if not cookie_name or cookie_name.lower() in _SESSION_COOKIE_NAMES:
                continue
            if is_control_cookie(entry.url, cookie_name):
                continue  # The app resets any fuzzed value
            extra_params.append({"name": cookie_name, "location": "cookie", "value": cookie_value})
            cookie_count += 1

    return extra_params


# Form/query CSRF token parameter names (exact, case-insensitive).
_CSRF_PARAM_NAMES = frozenset({
    "csrf", "_csrf", "csrf_token", "csrftoken", "csrfmiddlewaretoken", "_token",
    "authenticity_token", "user_token", "__requestverificationtoken", "xsrf_token",
    "_xsrf", "anticsrf", "csrf-token", "token_csrf", "form_token", "formkey",
})


def _csrf_form_spec(entry: "ProxyEntry", params: list) -> Optional[dict]:
    """Which param carries a form CSRF token and where a fresh one is served:
    the same-host Referer (the page with the form) or the URL itself."""
    from urllib.parse import urlparse

    param = next((p for p in params
                  if p.get("location") in ("query", "body")
                  and str(p.get("name", "")).lower() in _CSRF_PARAM_NAMES
                  and str(p.get("value", "")).strip()), None)
    if param is None:
        return None
    referer = next((v for k, v in entry.request_headers.items() if k.lower() == "referer"), "")
    source = entry.url
    if referer and urlparse(referer).netloc == urlparse(entry.url).netloc:
        source = referer
    return {"param": param["name"], "location": param["location"], "source_url": source}


def _entry_to_check_target(entry: "ProxyEntry", store=None, proxy_port: Optional[int] = None):
    """Convert a ProxyEntry into a CheckTarget for the active scanner.

    ``proxy_port`` is the proxy's ACTUAL listening port (it can differ from the
    requested one after a busy-port fallback or a runtime rebind). Agents that
    drive a browser through the MITM proxy (XSS confirmation) dial it; without
    it the CheckTarget default of 8080 is used.
    """
    from urllib.parse import parse_qs, urlparse
    import json as _json
    from dast.scanners.active_checks import CheckTarget, ServiceContext

    if entry.method == "CONNECT":
        return None

    parsed = urlparse(entry.url)

    # Skip paths that would destroy session state or application data.
    segment = destructive_segment(parsed.path)
    if segment:
        logger.debug("Scan skipped — session-destructive path", url=entry.url, segment=segment)
        return None
    params = []

    for name, values in parse_qs(parsed.query).items():
        params.append({"name": name, "location": "query", "value": values[0] if values else ""})

    # Path-segment parameters. Modern REST APIs carry identifiers in the path
    # (/users/v1/{id}, /orders/{ref}), and the injection agents can only fuzz
    # what lands in `params` — so a value-like path segment is a real injectable
    # surface (VAmPI's flagship SQLi is a path parameter). Only value-shaped
    # segments (numeric IDs, UUID/hex, or alphanumeric identifiers carrying a
    # digit) are emitted; static route tokens (users, v1, api) and file-like
    # segments are skipped so the probe surface and false-positive risk stay low.
    # A segment that names a server (/r/<id>@<host>) is a value too, dots and all.
    names_server = {selector.path_index for selector in path_selectors(entry.url)}
    for index, segment in enumerate(seg for seg in parsed.path.split("/") if seg):
        if _is_value_like_path_segment(segment) or index in names_server:
            params.append(
                {"name": segment, "location": "path", "value": segment, "path_index": index}
            )

    content_type = entry.request_headers.get("content-type", "").lower()

    # Only text-based content types can carry injectable parameters.
    # Binary bodies (images, audio, video, archives, protobuf, etc.) must never be
    # modified — doing so corrupts uploads and produces no useful security signal.
    _FUZZABLE_CT = (
        "application/json",
        "application/x-www-form-urlencoded",
        "application/graphql",
        "text/",
        "application/xml",
        "application/soap+xml",
    )
    _is_fuzzable_ct = any(content_type.startswith(ct) or ct in content_type for ct in _FUZZABLE_CT)
    _is_multipart = "multipart/form-data" in content_type

    raw_body: Optional[bytes] = None
    body_str = ""

    # For imported entries whose LLM-inferred body is prose (not real structured data),
    # try to borrow the real body from a browse/proxy entry on the same host + path.
    # This gives agents real parameter values and IDs instead of fictional placeholder text.
    if entry.source == "imported" and store is not None and entry.method in ("POST", "PUT", "PATCH"):
        _current_body_str = (entry.request_body or b"").decode("utf-8", errors="replace").strip()
        _body_looks_fake = (
            not _current_body_str
            or (not _current_body_str.startswith("{")
                and not _current_body_str.startswith("[")
                and "=" not in _current_body_str[:100])
        )
        if _body_looks_fake:
            try:
                from urllib.parse import urlparse as _up_borrow
                _borrow_path = _up_borrow(entry.url).path
                _borrow_segs = [s for s in _borrow_path.split("/") if s]
                _borrow_prefix = "/" + "/".join(_borrow_segs[:-1]) if len(_borrow_segs) > 1 else _borrow_path
                for _be in reversed(store.all_entries()):
                    if _be.source in ("agent", "imported"):
                        continue
                    if _be.host != entry.host:
                        continue
                    if _be.method != entry.method:
                        continue
                    if not _be.request_body:
                        continue
                    _be_path = _up_borrow(_be.url).path
                    if _be_path == _borrow_path or _be_path.startswith(_borrow_prefix):
                        _bs = _be.request_body[:200].decode("utf-8", errors="replace").strip()
                        if _bs.startswith("{") or _bs.startswith("[") or "=" in _bs[:80]:
                            entry.request_body = _be.request_body
                            _borrowed_ct = _be.request_headers.get("content-type", "")
                            if _borrowed_ct and not entry.request_headers.get("content-type"):
                                entry.request_headers = dict(entry.request_headers)
                                entry.request_headers["content-type"] = _borrowed_ct
                            content_type = _borrowed_ct.lower()
                            logger.debug(
                                "imported entry: borrowed real body from browse",
                                url=entry.url,
                                donor=_be_path,
                                body_len=len(_be.request_body),
                            )
                            break
            except Exception as _borrow_exc:
                logger.debug("imported entry: body borrow failed", error=str(_borrow_exc))

    if entry.request_body and (_is_fuzzable_ct or _is_multipart or not content_type):
        body_raw = entry.request_body
        body_str = body_raw.decode("utf-8", errors="replace")

        if _is_multipart or "webkitformboundary" in body_str[:200].lower():
            raw_body = body_raw  # kept for agents to inject into

            # Extract each file part's filename and Content-Type as fuzzable params.
            # Param name encodes both the field kind and the form-field name so the
            # injector knows which MIME header to rewrite, e.g.:
            #   multipart_filename:artwork   → rewrites  filename="..."
            #   multipart_ct:artwork         → rewrites  Content-Type: ...
            # The binary payload between CRLFCRLF and the next boundary is never touched.
            for m in re.finditer(
                r'Content-Disposition:[^\r\n]*?name="([^"]+)"'
                r'(?:[^\r\n]*?;\s*filename="([^"]*)")?'
                r'[^\r\n]*\r?\n(?:Content-Type:\s*([^\r\n]+))?',
                body_str,
            ):
                part_name = m.group(1)
                filename = m.group(2)
                part_ct = m.group(3)
                if filename is not None:
                    params.append({
                        "name": f"multipart_filename:{part_name}",
                        "location": "multipart_filename",
                        "value": filename,
                    })
                    # File parts: allow agents to replace the entire content
                    # (e.g. replace image bytes with an XSS probe or SSRF URL)
                    params.append({
                        "name": f"multipart_body:{part_name}",
                        "location": "multipart_body",
                        "value": "",
                    })
                if part_ct:
                    params.append({
                        "name": f"multipart_ct:{part_name}",
                        "location": "multipart_ct",
                        "value": part_ct.strip(),
                    })

            # Also parse the `operations` field for GraphQL variables (GraphQL-over-multipart)
            ops_match = re.search(
                r'name=["\']operations["\']\r?\n\r?\n(\{.*?\})\r?\n--',
                body_str, re.DOTALL,
            )
            body_str = ops_match.group(1) if ops_match else ""

    if body_str:
        try:
            data = _json.loads(body_str)
            if isinstance(data, dict):
                # GraphQL: extract variables as the actual parameters to fuzz.
                # Top-level keys (query, operationName, variables) are structural —
                # injecting payloads into the raw `query` string breaks GraphQL syntax.
                if "query" in data and isinstance(data.get("variables"), dict):
                    def _flatten_vars(obj: dict, prefix: str) -> None:
                        for k, v in obj.items():
                            full_key = f"{prefix}.{k}" if prefix else k
                            if isinstance(v, dict):
                                _flatten_vars(v, full_key)
                            elif isinstance(v, (str, int, float, bool)):
                                params.append({"name": full_key, "location": "body_graphql", "value": str(v)[:200]})
                    _flatten_vars(data["variables"], "")
                else:
                    # Flatten nested objects so nested fields are individually testable
                    # e.g. {"address":{"city":"x"}} → param "address.city" with value "x"
                    def _flatten_json(obj: dict, prefix: str) -> None:
                        for k, v in obj.items():
                            full_key = f"{prefix}.{k}" if prefix else k
                            if isinstance(v, dict):
                                _flatten_json(v, full_key)
                            elif isinstance(v, list):
                                params.append({"name": full_key, "location": "body", "value": str(v)[:200]})
                            else:
                                params.append({"name": full_key, "location": "body", "value": str(v) if v is not None else ""})
                    _flatten_json(data, "")
        except Exception:
            for part in body_str.split("&"):
                if "=" in part:
                    k, _, v = part.partition("=")
                    params.append({"name": k, "location": "body", "value": v})

    # For GET entries with no detected params, try to extract params from import_hints
    # (e.g. code hypotheses where suggested_payload = "username=victim@example.com")
    if not params and entry.method == "GET":
        for hint in (entry.import_hints or []):
            raw_payload = hint.get("payload", "") or ""
            # Extract "key=value" pairs from the payload string
            for part in raw_payload.split("&"):
                if "=" in part:
                    k, _, v = part.partition("=")
                    k = k.strip().lstrip("?")
                    if k:
                        params.append({"name": k, "location": "query", "value": v.strip()})
            param_name = hint.get("parameter", "")
            if param_name and not any(p["name"] == param_name for p in params):
                params.append({"name": param_name, "location": "query", "value": ""})
        # Still no params — skip (nothing for agents to fuzz)
        if not params:
            return None

    # Augment with header/cookie entrypoints. Done AFTER the paramless-GET skip
    # so static-asset GETs (no query/body params) are not resurrected into scans
    # just because they carry a User-Agent — header fuzzing augments endpoints
    # that already have a real parameter surface.
    # Agents test parameters in order and may run out of time: buttons go last.
    params.sort(key=_is_submit_button)
    params.extend(_extract_header_cookie_params(entry))

    # Build service context (Layer 2) from the service graph if available
    service_context = None
    if store is not None:
        group = store.service_graph.group_for_host(entry.host)
        if group and len(group.hosts) > 1:
            service_context = ServiceContext(
                group_id=group.id,
                sibling_hosts=[h for h in group.hosts if h != entry.host],
                shared_tokens=list(group.shared_tokens),
                shared_cookies=dict(group.shared_cookies),
            )

    # Build discovery context (Layer 3) — tech stack, JS endpoints, call chains
    discovery_context = None
    if store is not None:
        discovery_context = store.discovery_engine.enrich_target(entry.host, entry.url, params)

    # Build app profile hint (Layer 4) — LLM-synthesised app intelligence
    app_profile_hint = ""
    if store is not None:
        profile = store.discovery_engine.get_app_profile(entry.host)
        if profile:
            hint = profile.to_coordinator_hint()
            if hint:
                app_profile_hint = hint

    # Append Blazor circuit intelligence so the Blazor agent can fuzz with
    # real handler IDs observed in intercepted traffic (via BlazorDetectorPlugin).
    if store is not None and store.session_intelligence is not None:
        try:
            host_intel = store.session_intelligence.get(entry.host)
            handler_ids = host_intel.get_blazor_handler_ids()
            input_fields = host_intel.get_blazor_input_fields()
            if handler_ids:
                ids_str = ",".join(str(h) for h in handler_ids[:30])
                app_profile_hint += f"\nblazor_handler_ids: {ids_str}"
            if input_fields:
                app_profile_hint += f"\nblazor_input_fields: {','.join(input_fields[:10])}"
        except Exception as exc:
            logger.debug("failed to append Blazor circuit intelligence to hint", host=entry.host, error=str(exc))

    # Build threat model hint — architectural constraints for red-team validator
    threat_model_hint = ""
    if store is not None:
        threat_model = store.discovery_engine.get_threat_model(entry.host)
        if threat_model:
            hint = threat_model.to_validator_hint()
            if hint:
                threat_model_hint = hint

    # Build code hint — source code snippets relevant to this URL path
    code_hint = ""
    try:
        from urllib.parse import urlparse as _urlparse
        from dast.code_analysis import lookup_code_for_path
        _url_path = _urlparse(entry.url).path
        if _url_path and _url_path != "/":
            code_hint = lookup_code_for_path(_url_path)
    except Exception as exc:
        logger.debug("code lookup for target path failed", url=entry.url, error=str(exc))

    named_sessions = store.get_named_sessions() if store is not None else []

    target_headers = dict(entry.request_headers)
    cookie_samesite: dict[str, str] = {}
    if store is not None:
        try:
            from urllib.parse import urlparse as _urlparse_jar
            _host_jar = store.get_cookies_for_host(_urlparse_jar(entry.url).hostname or "") or []
            for _c in _host_jar:
                _cname = str(_c.get("name", "")).strip().lower()
                _ss = str(_c.get("sameSite", "")).strip().lower()
                if _cname and _ss in ("strict", "lax", "none"):
                    cookie_samesite[_cname] = _ss
            # Refresh the CSRF token on state-changing probes from the live cookie jar. A
            # CSRF-protected SPA 403s every POST/PUT/PATCH/DELETE without a current X-CSRF-Token,
            # and the captured header (if any) is usually stale or absent (e.g. a GET entry probed
            # as a write), so active write-endpoint testing is dead on arrival without this.
            if entry.method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
                from dast.proxy.auth_headers import inject_csrf
                inject_csrf(target_headers, _host_jar, refresh=True)
        except Exception as exc:
            logger.debug("Cookie jar inspection / CSRF refresh failed", url=entry.url, error=str(exc))
        # Proactive Bearer refresh: a captured entry replays the token
        # it was recorded with. When that JWT is expired or about to expire, swap
        # in the freshest one the app has used since, instead of probing with a
        # dead token (every probe 401s and every agent reports "no signal").
        try:
            from dast.session.auth_provider import bearer_needs_swap, collect_host_bearer, rec_is_fresh
            _auth_key = next((k for k in target_headers if k.lower() == "authorization"), None)
            _swapped = False
            if _auth_key and bearer_needs_swap(target_headers[_auth_key]):
                from urllib.parse import urlparse as _urlparse_bearer
                _rec = collect_host_bearer(store, _urlparse_bearer(entry.url).hostname or "")
                if rec_is_fresh(_rec) and f"Bearer {_rec['token']}" != target_headers[_auth_key]:
                    target_headers[_auth_key] = f"Bearer {_rec['token']}"
                    _swapped = True
                    logger.info("Scan target Bearer refreshed before expiry", url=entry.url)
            # Nothing fresher in history — use the token the OIDC refresh grant
            # obtained for the flow that issued this Bearer (the scan worker ran the grant
            # just before building the target; this lookup sends nothing).
            if _auth_key and not _swapped:
                from dast.session.sso_keepalive import replacement_bearer
                _fresh = replacement_bearer(store, target_headers[_auth_key])
                if _fresh:
                    target_headers[_auth_key] = f"Bearer {_fresh}"
                    logger.info("Scan target Bearer replaced by OIDC refresh", url=entry.url)
        except Exception as exc:
            logger.debug("Bearer refresh for scan target failed", url=entry.url, error=str(exc))

    known_read_urls: list[str] = []
    host_read_urls: list[str] = []
    if store is not None and entry.method.upper() in ("POST", "PUT", "PATCH"):
        base_no_query = (entry.url or "").split("?", 1)[0]
        if hasattr(store, "has_captured_request") and store.has_captured_request(base_no_query, "GET"):
            known_read_urls.append(base_no_query)
        host_read_urls = _collect_host_read_urls(store, entry, exclude=set(known_read_urls))

    return CheckTarget(
        method=entry.method,
        url=entry.url,
        headers=target_headers,
        body=body_str or None,
        params=params,
        raw_body=raw_body,
        service_context=service_context,
        discovery_context=discovery_context,
        app_profile_hint=app_profile_hint,
        threat_model_hint=threat_model_hint,
        code_hint=code_hint,
        import_hints=list(entry.import_hints) if entry.import_hints else None,
        named_sessions=named_sessions if named_sessions else None,
        focus_attack_types=list(getattr(entry, "focus_attack_types", None) or []) or None,
        only_attack_types=list(getattr(entry, "only_attack_types", None) or []) or None,
        cookie_samesite=cookie_samesite or None,
        proxy_port=int(proxy_port) if proxy_port else 8080,
        csrf_form=_csrf_form_spec(entry, params),
        taint_store=getattr(store, "taint_store", None) if store is not None else None,
        known_read_urls=known_read_urls or None,
        host_read_urls=host_read_urls or None,
    )


_STATIC_READ_EXT_RE = re.compile(
    r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|pdf|zip)(?:$|\?)",
    re.IGNORECASE,
)


def _shared_path_segments(path_a: str, path_b: str) -> int:
    segs_a = [s for s in (path_a or "").strip("/").split("/") if s]
    segs_b = [s for s in (path_b or "").strip("/").split("/") if s]
    shared = 0
    for a, b in zip(segs_a, segs_b):
        if a == b:
            shared += 1
        else:
            break
    return shared


def _collect_host_read_urls(
    store: object,
    entry: object,
    exclude: Optional[set] = None,
    max_urls: int = 6,
) -> list[str]:
    """Return up to ``max_urls`` captured same-host GET HTML/JSON view URLs for post-seed taint sweeps.

    Prioritizes views sharing the longest path prefix with ``entry.path`` (so sibling
    routes under the same app module/tenant rank ahead of unrelated sections), and most
    recently captured entries within ties.
    """
    if not hasattr(store, "in_scope_entries"):
        return []
    host = getattr(entry, "host", "") or ""
    src_path = getattr(entry, "path", "") or "/"
    if not host:
        return []
    excluded = set(exclude or ())
    is_cap = getattr(store, "is_captured_entry", None)
    scored: list[tuple[int, int, str]] = []
    seen_base: set[str] = set()
    try:
        entries = list(store.in_scope_entries())
    except Exception:
        return []
    for idx, cand in enumerate(entries):
        if getattr(cand, "host", "") != host:
            continue
        if (getattr(cand, "method", "") or "").upper() != "GET":
            continue
        if callable(is_cap) and not is_cap(cand):
            continue
        status = getattr(cand, "response_status", None)
        if status is None or not (200 <= int(status) < 400):
            continue
        cand_url = (getattr(cand, "url", "") or "").strip()
        if not cand_url or _STATIC_READ_EXT_RE.search(cand_url):
            continue
        cand_path = getattr(cand, "path", "") or "/"
        if destructive_segment(cand_url):
            continue
        resp_hdrs = getattr(cand, "response_headers", None) or {}
        ctype = ""
        for hk, hv in resp_hdrs.items():
            if hk.lower() == "content-type":
                ctype = str(hv).lower()
                break
        if ctype and not any(tok in ctype for tok in ("html", "json", "xml", "text/plain")):
            continue
        base = cand_url.split("?", 1)[0]
        if base in excluded or cand_url in excluded or base in seen_base:
            continue
        seen_base.add(base)
        prefix_score = _shared_path_segments(src_path, cand_path)
        scored.append((prefix_score, idx, cand_url))

    scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return [u for _, _, u in scored[:max_urls]]
