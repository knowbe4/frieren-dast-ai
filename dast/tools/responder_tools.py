"""
Impersonate the target's backend, and find where the target lets the caller choose it.

  1. ``find_backend_selectors`` reads captured traffic (or one URL) for values that name a
     server: ``/r/<id>@<host>``, a ``keyServer`` parameter, a URL inside a path.
  2. ``responder_set`` starts a server that plays that backend and chooses the URL its
     answer carries. Put its address in the selector with ``send_request``.
  3. ``responder_poll`` tells what the target asked, and whether it followed that URL.

The server lives in the dashboard process, so every caller talks to it over HTTP.
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List

from dast.discovery.backend_selector import find_backend_selectors
from dast.tools.base import Tool, register
from dast.tools.context import ToolContext

_POLL_INTERVAL_SECONDS = 0.5
_MAX_WAIT_SECONDS = 120


async def _call(ctx: ToolContext, method: str, body: Dict[str, Any] | None = None) -> Dict[str, Any]:
    import httpx

    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.request(method, f"{ctx.dashboard_base_url}/api/responder", json=body)
            data = resp.json()
    except Exception as exc:  # noqa: BLE001 - tools answer with an error, they do not raise
        return {"ok": False, "error": f"dashboard not reachable: {str(exc)[:200]}"}
    if resp.status_code >= 400:
        return {"ok": False, "error": str(data.get("error") or data.get("detail") or resp.status_code)[:300]}
    return {"ok": True, **data}


async def _find_selectors(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    from urllib.parse import parse_qsl, urlsplit

    from dast.tools.history_tools import _get_history

    url = str(args.get("url", "") or "").strip()
    if url:
        entries: List[Dict[str, Any]] = [{"url": url, "method": "GET"}]
    else:
        history = await _get_history(ctx, {"host": args.get("host", ""), "limit": 500})
        if not history.get("ok"):
            return history
        entries = history["entries"]
    found: Dict[tuple, Dict[str, Any]] = {}
    for entry in entries:
        address = str(entry.get("url", ""))
        if not url and not ctx.is_in_scope(address):
            continue
        try:
            query = parse_qsl(urlsplit(address).query, keep_blank_values=True)
        except ValueError:
            continue
        params = [{"name": name, "location": "query", "value": value} for name, value in query]
        for selector in find_backend_selectors(address, params):
            place = selector.path_index if selector.location == "path" else selector.param
            key = (entry.get("method"), urlsplit(address).netloc, selector.location, place, selector.kind)
            found.setdefault(key, {"method": entry.get("method"), "url": address, "entry_id": entry.get("id"),
                                   **selector.to_dict()})
    selectors = sorted(found.values(), key=lambda item: item["confidence"] != "strong")
    return {"ok": True, "count": len(selectors), "selectors": selectors[:100],
            "note": "a selector is a place to test, not a finding"}


async def _responder_set(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    result = await _call(ctx, "POST", {name: args[name] for name in _SET_SCHEMA["properties"] if name in args})
    if result.get("ok"):
        result.pop("requests", None)
        result["hint"] = ("Put `authority` (or `url`) where the request names its backend, send it with "
                          "send_request, then call responder_poll.")
        if result.get("authority", "").startswith("127."):
            result["note"] = ("It listens on this machine only. A target elsewhere cannot reach it until "
                              "OOB_RESPONDER_HOST and OOB_RESPONDER_BIND are set and Frieren is restarted.")
    return result


async def _responder_poll(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    try:
        wait = max(0.0, min(float(args.get("wait_seconds", 0) or 0), _MAX_WAIT_SECONDS))
    except (TypeError, ValueError):
        wait = 0.0
    deadline = asyncio.get_running_loop().time() + wait
    while True:
        state = await _call(ctx, "GET")
        if not state.get("ok"):
            return state
        if not state.get("running"):
            return {"ok": False, "error": "the responder is not running: call responder_set first"}
        if state["requests"] or asyncio.get_running_loop().time() >= deadline:
            return {**state, "contacted": bool(state["requests"]), "url_followed": bool(state["followed"])}
        await asyncio.sleep(_POLL_INTERVAL_SECONDS)


async def _responder_stop(ctx: ToolContext, _args: Dict[str, Any]) -> Dict[str, Any]:
    return await _call(ctx, "DELETE")


_SET_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "url": {"type": "string",
                "description": "URL the answer carries: file:///..., an internal address, or empty for a "
                               "tracked URL of the responder itself (proves the target follows it)."},
        "redirect": {"type": "boolean", "description": "Send the URL as a 302 instead of in a document."},
        "fields": {"type": "object", "additionalProperties": {"type": "string"},
                   "description": "Extra fields the target expects in the document (for example a key)."},
        "body": {"type": "string", "description": "A whole answer instead of the generated JSON or SOAP one; "
                                                  "{{url}} stands for the URL."},
        "content_type": {"type": "string", "description": "Content type of `body`."},
        "status": {"type": "integer", "description": "HTTP status of the answer (default 200)."},
        "steps": {"type": "array",
                  "description": "Change the URL later, for a target that checks it once and fetches it again.",
                  "items": {"type": "object", "properties": {
                      "url": {"type": "string"},
                      "after_requests": {"type": "integer", "description": "Once this many requests were answered."},
                      "after_seconds": {"type": "number", "description": "Once this many seconds have passed."}},
                      "required": ["url"]}},
    },
    "required": [],
}

register(Tool(
    name="find_backend_selectors",
    description=(
        "List request values that choose WHICH SERVER the target talks to (id@host in a path, a server/host/"
        "endpoint parameter, a URL inside a path), from captured in-scope traffic or from one url. Sends nothing.\n"
        "Use this when: looking for SSRF that has no obvious URL parameter. Whoever controls such a value "
        "controls everything the target receives from that backend. Next step: responder_set.\n"
        "A selector is a lead, never a finding by itself."),
    input_schema={"type": "object", "properties": {
        "url": {"type": "string", "description": "Check only this URL instead of the captured traffic."},
        "host": {"type": "string", "description": "Only captured requests to hosts containing this text."}},
        "required": []},
    handler=_find_selectors, tags=["recon", "read"]))

register(Tool(
    name="responder_set",
    description=(
        "Play the target's backend: start a server (once) and choose what it answers from now on. The answer is "
        "JSON, or a SOAP envelope for a SOAP call, with your URL in every field a client is likely to read.\n"
        "Use this when: a request names the backend the target contacts (find_backend_selectors). First leave "
        "`url` empty to prove that the target follows a URL it was given, then try file:///etc/passwd, "
        "file:///C:/Windows/win.ini or http://127.0.0.1:<port>/ and compare the target's answers.\n"
        "Do NOT use this for a plain callback (use oob_generate). Third-party URLs are refused."),
    input_schema=_SET_SCHEMA, handler=_responder_set, tags=["oob"]))

register(Tool(
    name="responder_poll",
    description=(
        "What the target asked the responder: `contacted` (it called the backend you named), `url_followed` (it "
        "fetched the tracked URL from the answer), and every request received.\n"
        "Use this after responder_set and send_request; wait_seconds waits for the first request."),
    input_schema={"type": "object", "properties": {
        "wait_seconds": {"type": "number", "description": "Wait up to this long for a request (max 120)."}},
        "required": []},
    handler=_responder_poll, tags=["oob"]))

register(Tool(
    name="responder_stop",
    description="Stop the responder started by responder_set and forget what it recorded.",
    input_schema={"type": "object", "properties": {}}, handler=_responder_stop, tags=["oob"]))
