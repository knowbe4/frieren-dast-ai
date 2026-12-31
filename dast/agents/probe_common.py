"""Shared probe plumbing for the VulnAgents — the single home for the injection
dispatch, the time oracle, and the OOB confirmation.

Before this module, every agent carried its own copy of the param-location
dispatch (query/body/body_graphql/multipart/path/header/cookie) and its own copy
of the sqlmap-style time differential. The copies had already drifted (cmdi lost
header/cookie/multipart injection entirely; the XXE agent's OOB phase died on a
nonexistent API) — drift here is how real bugs are born, so new agents MUST use
these helpers instead of re-implementing.

Transport injection: ``send_probe`` takes the transport callable as an argument
(``send=``), defaulting to ``active_checks._send``. Agents pass their own
module-level ``_send`` so per-module test patches keep working unchanged.

Deliberately NOT migrated (diverging semantics, documented):
- ``business_logic_agent._send_probe`` — own body/GraphQL injectors + explicit
  source tagging ("scan" vs "agent");
- ``llm_injection_agent._send_probe`` — adds a ``body_raw`` JSON prompt-key
  location;
- the per-agent response-similarity helpers (the ratio bands are intentional
  per-agent decisions, not drift);
- jwt tooling internals of the passive plugins (the JwtAgent — round 3-E — uses
  probe_common for its transport and dast/utils/jwt for the primitives).
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Awaitable, Callable, Optional, Tuple

from dast.scanners.active_checks import (
    _inject_body,
    _inject_cookie,
    _inject_header,
    _inject_multipart,
    _inject_path,
    _inject_query,
    response_elapsed_ms,
    scaled_delay_variant,
    _send as _default_send,
)

from dast.scanners.control_cookies import is_control_cookie, observe_cookie_probe

if TYPE_CHECKING:
    import httpx
    from dast.scanners.active_checks import CheckTarget
    from dast.scanners.collaborator import CollaboratorService

# The transport callable: (client, method, url, headers, body, **kwargs) -> resp.
Send = Callable[..., Awaitable[Optional["httpx.Response"]]]

# Which param locations each caller's dispatch honors. ``None`` = the full
# superset (query, body, body_graphql, multipart_*, path, header, cookie).
LOCATIONS_ALL = None
# The historical surface of xss/discovery/ssrf/file_read — no path injection.
LOCATIONS_NO_PATH = frozenset({"query", "body", "body_graphql", "multipart",
                               "header", "cookie"})
# cmdi injects at every recorded location. It used to route header/cookie/
# multipart params to a query-string fallback, i.e. probe `?user-agent=;id` —
# a parameter the server never reads — so those entrypoints cost the full cmdi
# sweep (time-based sleeps included) while testing nothing. Query stays the
# fallback only for an unrecognised location.
LOCATIONS_CMDI = frozenset({"query", "body", "body_graphql", "multipart", "path",
                            "header", "cookie"})


def _location_family(location: str) -> str:
    """Collapse the multipart_* variants (multipart_filename/multipart_body/
    multipart_ct) into the single "multipart" family."""
    return "multipart" if location.startswith("multipart_") else location


def build_probe_request(
    target: "CheckTarget",
    param: dict,
    payload: str,
    *,
    locations: Optional[frozenset] = None,
    query_fallback: bool = False,
) -> Optional[Tuple[str, dict, object]]:
    """Build the (url, headers, body) for injecting ``payload`` into ``param`` at
    its recorded location — the shared superset dispatch (formerly re-implemented
    per agent). Returns None when the location is not injectable (or not in
    ``locations``), unless ``query_fallback`` routes unknown locations to a query
    injection instead (cmdi's documented behavior)."""
    loc = param.get("location", "query")
    family = _location_family(loc)
    allowed = locations if locations is not None else {
        "query", "body", "body_graphql", "multipart", "path", "header", "cookie"}

    if family in allowed:
        if family == "query":
            url = _inject_query(target.url, param["name"], payload)
            return url, target.headers, target.body
        if family in ("body", "body_graphql"):
            body = _inject_body(
                target.body or "", param["name"], payload,
                target.headers.get("content-type", ""),
                location=loc,
            )
            return target.url, target.headers, body
        if family == "multipart":
            raw = _inject_multipart(target.raw_body or b"", param["name"], payload)
            return target.url, target.headers, raw
        if family == "path":
            url = _inject_path(target.url, param.get("path_index", 0), payload)
            return url, target.headers, target.body
        if family == "header":
            headers = _inject_header(target.headers, param["name"], payload)
            return target.url, headers, target.body
        if family == "cookie":
            headers = _inject_cookie(target.headers, param["name"], payload)
            return target.url, headers, target.body

    if query_fallback:
        url = _inject_query(target.url, param["name"], payload)
        return url, target.headers, target.body
    return None


_TOKEN_CAP = 512


def _extract_form_token(html: str, name: str) -> Optional[str]:
    """Value of hidden input / meta ``name`` in ``html`` (either attribute order)."""
    import re as _re

    n = _re.escape(name)
    for pattern in (
        rf"<input[^>]*name=[\"']{n}[\"'][^>]*value=[\"']([^\"']{{1,{_TOKEN_CAP}}})[\"']",
        rf"<input[^>]*value=[\"']([^\"']{{1,{_TOKEN_CAP}}})[\"'][^>]*name=[\"']{n}[\"']",
        rf"<meta[^>]*name=[\"']{n}[\"'][^>]*content=[\"']([^\"']{{1,{_TOKEN_CAP}}})[\"']",
    ):
        m = _re.search(pattern, html or "", _re.IGNORECASE)
        if m:
            return m.group(1)
    return None


async def _with_fresh_csrf(target: "CheckTarget", client, param: dict,
                           transport: Send) -> "CheckTarget":
    """Re-extract a rotating form CSRF token before a probe. Once two
    consecutive fetches return the same token it is static: reuse it, stop
    fetching. Never touches the probe when the CSRF param itself is the one
    under test, or when no fresh token can be read (the probe goes as before)."""
    import dataclasses

    form = getattr(target, "csrf_form", None)
    if not form or param.get("name") == form.get("param"):
        return target
    token = form.get("token")
    if form.get("state") != "static":
        headers = {k: v for k, v in (target.headers or {}).items()
                   if k.lower() not in ("content-type", "content-length")}
        try:
            page = await transport(client, "GET", form["source_url"], headers, None)
        except Exception:  # noqa: BLE001 — a failed refresh never blocks the probe
            page = None
        fresh = _extract_form_token(getattr(page, "text", "") or "", form["param"]) if page is not None else None
        if fresh is None:
            if form.get("state") is None:
                form["state"] = "static"  # the source page does not serve it: stop trying
            return target if token is None else _replace_csrf(target, form, token, dataclasses)
        form["state"] = "static" if fresh == token else "rotating"
        form["token"] = token = fresh
        # Propagate any rotated anti-forgery Set-Cookie issued by the form GET page.
        page_headers = getattr(page, "headers", None)
        if page_headers is not None and hasattr(page_headers, "get"):
            try:
                from http.cookies import SimpleCookie
                sc_raw = page_headers.get("set-cookie") or page_headers.get("Set-Cookie") or ""
                if sc_raw:
                    jar = SimpleCookie()
                    jar.load(sc_raw)
                    merged_hdrs = dict(target.headers or {})
                    for cname, morsel in jar.items():
                        merged_hdrs = _inject_cookie(merged_hdrs, cname, morsel.value)
                    target = dataclasses.replace(target, headers=merged_hdrs)
            except Exception:
                pass
    if token is None:
        return target
    return _replace_csrf(target, form, token, dataclasses)


def _extract_dotted_json(data: object, dotted: str) -> Optional[str]:
    cur = data
    for seg in (dotted or "").split("."):
        if not seg:
            continue
        if isinstance(cur, dict) and seg in cur:
            cur = cur[seg]
        elif isinstance(cur, list) and seg.isdigit() and int(seg) < len(cur):
            cur = cur[int(seg)]
        else:
            return None
    if isinstance(cur, (str, int, float)) and not isinstance(cur, bool):
        return str(cur)
    return None


async def _with_fresh_upload(
    target: "CheckTarget",
    client,
    param: dict,
    transport: Send,
) -> "CheckTarget":
    """Re-execute an upstream upload pre-step when testing sibling form fields so
    single-use/expiring ``tmpname`` handles stay valid across probes."""
    import dataclasses
    import json as _json

    up = getattr(target, "upload_form", None)
    if not isinstance(up, dict):
        return target
    mappings = up.get("field_to_param") or []
    if not mappings:
        return target
    # When the parameter under test IS the upload handle itself (e.g. LFI payload in
    # uploader-0-tmpname), skip the pre-upload since the probe overwrites it anyway.
    target_params = {str(dst) for _, dst in mappings}
    if param.get("name") in target_params and len(target_params) == 1:
        return target

    up_headers = {
        k: v for k, v in dict(up.get("headers") or {}).items()
        if k.lower() != "content-length"
    }
    # Carry current session cookies onto the upload pre-step
    cur_cookie = (target.headers or {}).get("Cookie") or (target.headers or {}).get("cookie")
    if cur_cookie:
        up_headers["Cookie"] = cur_cookie
    up_body = up.get("body")
    if isinstance(up_body, bytes):
        body_payload: object = up_body.decode("utf-8", errors="replace")
    else:
        body_payload = up_body
    try:
        resp = await transport(
            client,
            str(up.get("method") or "POST"),
            str(up.get("url") or ""),
            up_headers,
            body_payload,
        )
    except Exception:
        return target
    if resp is None or not getattr(resp, "text", ""):
        return target
    try:
        payload_json = _json.loads(resp.text)
    except Exception:
        return target
    new_body = target.body or ""
    ctype = (target.headers or {}).get("content-type", "")
    changed = False
    for json_field, submit_param in mappings:
        if submit_param == param.get("name"):
            continue
        fresh_val = _extract_dotted_json(payload_json, str(json_field))
        if fresh_val:
            new_body = _inject_body(new_body, str(submit_param), fresh_val, ctype, location="body")
            changed = True
    return dataclasses.replace(target, body=new_body) if changed else target


async def prepare_stateful_target(
    target: "CheckTarget",
    client,
    param: dict,
    transport: Optional[Send] = None,
) -> "CheckTarget":
    """Refresh stateful form prerequisites (rotating CSRF token + rotated cookies +
    upstream chunked upload handles) before constructing a probe request."""
    send_fn = transport if transport is not None else _default_send
    if getattr(target, "csrf_form", None):
        target = await _with_fresh_csrf(target, client, param, send_fn)
    if getattr(target, "upload_form", None):
        target = await _with_fresh_upload(target, client, param, send_fn)
    return target


def _replace_csrf(target, form, token, dataclasses):
    if form["location"] == "query":
        return dataclasses.replace(target, url=_inject_query(target.url, form["param"], token))
    body = _inject_body(target.body or "", form["param"], token,
                        (target.headers or {}).get("content-type", ""), location="body")
    return dataclasses.replace(target, body=body)


async def send_probe(
    target: "CheckTarget",
    client: "httpx.AsyncClient",
    param: dict,
    payload: str,
    *,
    timeout: Optional[float] = None,
    send: Optional[Send] = None,
    locations: Optional[frozenset] = None,
    query_fallback: bool = False,
    forward_payload: bool = False,
) -> Optional["httpx.Response"]:
    """Inject ``payload`` into ``param`` at its recorded location and send it
    through ``send`` (defaulting to the shared ``active_checks._send``; agents
    pass their module-level ``_send`` so per-module test patches keep working).

    Transport-kwarg forwarding mirrors each migrating agent's historical behavior:
    ``timeout`` is forwarded when given (sqli/cmdi time probes), ``payload`` only
    when ``forward_payload=True`` (cmdi's x-dast-payload history tagging)."""
    transport = send if send is not None else _default_send
    is_cookie = param.get("location") == "cookie"
    if is_cookie and is_control_cookie(target.url, param.get("name", "")):
        return None  # The app resets this cookie — probing it tests nothing
    if getattr(target, "csrf_form", None) or getattr(target, "upload_form", None):
        target = await prepare_stateful_target(target, client, param, transport)
    request = build_probe_request(target, param, payload,
                                  locations=locations, query_fallback=query_fallback)
    if request is None:
        return None
    url, headers, body = request
    kwargs = {}
    if timeout is not None:
        kwargs["timeout"] = timeout
    if forward_payload:
        kwargs["payload"] = payload
    resp = await transport(client, target.method, url, headers, body, **kwargs)
    if is_cookie:
        observe_cookie_probe(target.url, param.get("name", ""), payload, resp)
    return resp


async def timed_probe_ms(
    send_probe_fn: Callable[..., Awaitable[Optional["httpx.Response"]]],
    target: "CheckTarget",
    client: "httpx.AsyncClient",
    param: dict,
    payload: str,
    timeout_s: float,
) -> Tuple[float, Optional["httpx.Response"]]:
    """One timed send: (elapsed_ms, response). The shared core of both agents'
    ``_timed_send`` — elapsed is the server round-trip measured by httpx inside
    the probe semaphore, not wall-clock."""
    resp = await send_probe_fn(target, client, param, payload, timeout=timeout_s)
    return (response_elapsed_ms(resp) if resp is not None else 0.0), resp


async def time_candidate_pair(
    send_probe_fn: Callable[..., Awaitable[Optional["httpx.Response"]]],
    target: "CheckTarget",
    client: "httpx.AsyncClient",
    param: dict,
    payload: str,
    control_value: str,
    timeout_s: float,
) -> Tuple[float, float, Optional["httpx.Response"]]:
    """Candidate measurement (MUST be called while holding
    ``serialize_time_probe()``): the SLEEP payload vs its zero-delay control sent
    immediately before it — sqlmap's true/false differential. Identical
    query-parsing path, same ambient-load epoch, so the delta isolates the
    server-side sleep. Returns (control_ms, probe_ms, probe_response)."""
    control_ms, _ = await timed_probe_ms(send_probe_fn, target, client, param,
                                         control_value, timeout_s)
    probe_ms, resp = await timed_probe_ms(send_probe_fn, target, client, param,
                                          payload, timeout_s)
    return control_ms, probe_ms, resp


async def time_confirm_scaling(
    send_probe_fn: Callable[..., Awaitable[Optional["httpx.Response"]]],
    target: "CheckTarget",
    client: "httpx.AsyncClient",
    param: dict,
    payload: str,
    control_value: str,
    primary_delta_ms: float,
    *,
    confirm_delay_s: int,
    confirm_floor_ms: float,
    scaling_margin_ms: float,
    timeout_s: float,
) -> Tuple[bool, float, Optional["httpx.Response"]]:
    """Delay-scaling confirmation (sqlmap's method; MUST be called while holding
    ``serialize_time_probe()`` so it cannot starve re-acquiring the contended
    lock): re-probe with a distinct shorter sleep and require (a) the shorter
    sleep to clearly delay the response (floor) and (b) the primary (longer)
    sleep to have added measurably MORE than the shorter one (margin) — ambient
    spikes are uncorrelated with the requested delay and cannot satisfy the
    scaling relation. Returns (confirmed, confirm_delta_ms, resp). The caller
    owns the reproduce-fallback for payloads with no rewritable sleep construct
    (``scaled_delay_variant`` returning None => (False, 0.0, None) here)."""
    confirm_payload = scaled_delay_variant(payload, confirm_delay_s)
    if confirm_payload is None:
        return False, 0.0, None
    control_ms, _ = await timed_probe_ms(send_probe_fn, target, client, param,
                                         control_value, timeout_s)
    confirm_ms, resp = await timed_probe_ms(send_probe_fn, target, client, param,
                                            confirm_payload, timeout_s)
    confirm_delta_ms = confirm_ms - control_ms
    confirmed = (
        resp is not None
        and confirm_delta_ms >= confirm_floor_ms     # shorter sleep clearly delayed
        and confirm_ms >= confirm_floor_ms
        and (primary_delta_ms - confirm_delta_ms) >= scaling_margin_ms  # longer added more
    )
    return confirmed, confirm_delta_ms, resp


async def oob_confirm(
    collaborator: "CollaboratorService",
    token: str,
    settle_seconds: float = 1.5,
) -> bool:
    """Settle, then token-scoped hit check. The one OOB confirmation path —
    agents issue a token per payload and check THAT token (never a global
    poll), so concurrent agents cannot attribute each other's callbacks."""
    if collaborator is None:
        return False
    from dast.scanners import collaborator as collab_api
    await asyncio.sleep(collab_api.settle_seconds(collaborator, settle_seconds))
    await collab_api.sync(collaborator)
    return bool(collaborator.was_hit(token))
