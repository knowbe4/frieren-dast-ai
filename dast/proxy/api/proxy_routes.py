"""
Proxy core routes: entries, scan, scan-queue, clear, overview, hosts, ca.crt.
"""

from __future__ import annotations

import asyncio
import json
from html import escape as _esc
from importlib.metadata import version as _pkg_version
from typing import Optional
from urllib.parse import parse_qsl

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from dast.proxy.api.context import DashboardContext
from dast.proxy.history_search import search_entries
from dast.utils import scan_window
from dast.utils.logger import get_logger

logger = get_logger(__name__)

_APP_VERSION = _pkg_version("dast-ai")

# Headers a normal browser navigation/form-submit already manages itself —
# anything outside this set (Authorization, X-CSRF-Token, custom API keys,
# etc.) cannot be replicated by opening a link, so we warn instead of
# silently dropping it.
_BROWSER_MANAGED_HEADERS = frozenset({
    "host", "cookie", "connection", "content-length", "content-type",
    "accept", "accept-encoding", "accept-language", "user-agent",
    "cache-control", "pragma", "referer", "origin",
    "upgrade-insecure-requests", "dnt", "te", "priority",
})

# HTML forms can only submit as GET or POST — PUT/PATCH/DELETE have no
# faithful browser-navigation equivalent.
_FORM_SUBMITTABLE_METHODS = frozenset({"GET", "POST"})


def _unreproducible_headers(request_headers: dict) -> list:
    return [
        k for k in (request_headers or {})
        if k.lower() not in _BROWSER_MANAGED_HEADERS
        and not k.lower().startswith("sec-")
    ]


def _form_fields_from_body(body: str) -> tuple:
    """Best-effort decomposition of a request body into form fields.

    Returns (fields, warnings). A JSON body is flattened to its top-level
    scalar keys (nested values are dropped and reported as a warning) since
    an HTML form can only submit as application/x-www-form-urlencoded or
    multipart — never raw JSON.
    """
    if not body:
        return [], []
    try:
        data = json.loads(body)
    except Exception:
        return parse_qsl(body, keep_blank_values=True), []

    if not isinstance(data, dict):
        return [], ["The original body was JSON but not an object, so it cannot be "
                     "represented as form fields — reproduction will send no body."]

    fields, dropped = [], []
    for key, value in data.items():
        if isinstance(value, (str, int, float, bool)) or value is None:
            fields.append((key, "" if value is None else str(value)))
        else:
            dropped.append(key)

    warning = ("The original body was JSON — it is submitted here as form-encoded "
               "data instead, so the Content-Type the server receives will differ "
               "from the original request.")
    if dropped:
        warning += f" Nested fields were dropped: {', '.join(dropped)}."
    return fields, [warning]


# Browsers drop leading/trailing C0 controls and spaces from a URL and remove
# tab/CR/LF anywhere in it before reading the scheme, so "\x01 java\tscript:"
# is still javascript:. Same normalisation here before the scheme check.
_URL_EDGE_STRIP = "".join(chr(c) for c in range(0x21))
_URL_INNER_STRIP = str.maketrans("", "", "\t\n\r")


def _is_web_url(url) -> bool:
    """True only for an http:/https: URL, the only schemes this page may link to.

    The page is served on the dashboard origin, so a javascript: (or data:,
    file:, custom-handler) URL from an imported session would run or open with
    the dashboard's privileges when the operator clicks the link or submits
    the form.
    """
    if not isinstance(url, str):
        return False
    cleaned = url.strip(_URL_EDGE_STRIP).translate(_URL_INNER_STRIP)
    scheme, sep, _ = cleaned.partition(":")
    return bool(sep) and scheme.lower() in ("http", "https")


def _build_reproduce_html(entry_dict: dict) -> str:
    method = (entry_dict.get("method") or "GET").upper()
    url = entry_dict.get("url") or ""
    body = entry_dict.get("request_body") or ""
    headers = entry_dict.get("request_headers") or {}

    warnings: list = []
    extra_headers = _unreproducible_headers(headers)
    if extra_headers:
        warnings.append(
            "This request also relied on custom headers a browser navigation "
            "cannot send: " + ", ".join(extra_headers) +
            ". Use \"Copy as cURL\" for an exact reproduction of those."
        )

    is_get_like = method in ("GET", "HEAD")
    warning_html = "".join(f'<li>{_esc(w)}</li>' for w in warnings)
    warning_block = (
        f'<ul class="warn">{warning_html}</ul>' if warnings else ""
    )

    if not _is_web_url(url):
        # No link and no form: the URL is shown as text below, never navigable.
        body_html = ""
        warning_block += ('<ul class="warn"><li>This request\'s URL is not an http or https '
                          'URL, so it cannot be opened from here.</li></ul>')
        action_html = ""
    elif is_get_like:
        body_html = ""
        action_html = f'<a class="go" href="{_esc(url)}">OK — go to URL</a>'
    else:
        if method not in _FORM_SUBMITTABLE_METHODS:
            warnings.append(
                f"This was a {method} request. Browser forms can only send GET or "
                "POST — it will be submitted as POST, which the server may reject "
                "or misinterpret. Use \"Copy as cURL\" for an exact reproduction."
            )
            warning_html = "".join(f'<li>{_esc(w)}</li>' for w in warnings)
            warning_block = f'<ul class="warn">{warning_html}</ul>'
        fields, body_warnings = _form_fields_from_body(body)
        for w in body_warnings:
            warning_block += f'<ul class="warn"><li>{_esc(w)}</li></ul>'
        inputs = "".join(
            f'<input type="hidden" name="{_esc(k)}" value="{_esc(v)}">'
            for k, v in fields
        )
        form_method = "POST" if method not in _FORM_SUBMITTABLE_METHODS else method
        body_html = (
            f'<form id="repro-form" method="{form_method}" action="{_esc(url)}">'
            f'{inputs}</form>'
        )
        action_html = '<button class="go" onclick="document.getElementById(\'repro-form\').submit()">OK — submit request</button>'

    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Reproducing request</title>
<style>
  body {{ font-family: -apple-system, sans-serif; background:#1a1a1a; color:#ddd; padding:32px; }}
  code {{ background:#2a2a2a; padding:2px 6px; border-radius:3px; }}
  ul.warn {{ background:#332b00; border:1px solid #665500; color:#ffd866; padding:10px 16px; border-radius:4px; }}
  a.go, button.go {{ display:inline-block; margin-top:16px; padding:8px 16px; background:#3a7; color:#fff;
                      text-decoration:none; border:none; border-radius:4px; cursor:pointer; font-size:13px; }}
</style></head>
<body>
  <p>Reproducing: <code>{_esc(method)} {_esc(url)}</code></p>
  {warning_block}
  {body_html}
  <p>{action_html}</p>
</body></html>"""


def make_router(ctx: DashboardContext) -> APIRouter:
    router = APIRouter()
    store = ctx.store
    scan_queue = ctx.scan_queue
    scan_queue_state = ctx.scan_queue_state

    @router.get("/api/version")
    async def get_version():
        return {"version": _APP_VERSION}

    @router.get("/ca.crt")
    async def download_ca():
        if ctx.ca is None:
            return JSONResponse({"error": "CA not available"}, status_code=404)
        return Response(
            content=ctx.ca.ca_cert_pem,
            media_type="application/x-x509-ca-cert",
            headers={"Content-Disposition": "attachment; filename=dast-ai-ca.crt"},
        )

    @router.get("/api/proxy-env")
    async def get_proxy_env(shell: str = "sh"):
        """Env vars that route the operator's CLI tools through this proxy and
        trust its CA (curl, requests/httpx, node, git, pip, aws)."""
        from dast.proxy.proxy_env import proxy_env, render
        if ctx.ca is None:
            return JSONResponse({"error": "CA not available"}, status_code=404)
        host = ctx.proxy_host if ctx.proxy_host not in ("0.0.0.0", "::") else "127.0.0.1"
        try:
            env = proxy_env(host, ctx.proxy_port, ca_cert_path=ctx.ca.ca_cert_path)
        except FileNotFoundError as exc:
            # Fixed message, detail only in the log: never echo the CA path back
            # to the client (CodeQL py/stack-trace-exposure).
            logger.warning("proxy-env: CA missing", error=str(exc))
            return JSONResponse(
                {"error": "CA certificate not found — start `dast-ai proxy` once to create it"},
                status_code=404)
        return {"env": env, "script": render(env, shell if shell in ("sh", "fish", "powershell") else "sh")}

    @router.post("/api/client-error")
    async def client_error(body: dict):
        from dast.utils.logger import get_logger
        logger = get_logger(__name__)
        logger.error(
            "Dashboard JS error",
            message=body.get("message", ""),
            source=body.get("source", ""),
            line=body.get("line", 0),
            col=body.get("col", 0),
            stack=body.get("stack", ""),
        )
        return JSONResponse({"ok": True})

    @router.get("/api/overview")
    async def get_overview():
        all_entries = [e for e in store.all_entries() if e.source != "out-of-scope"]
        all_findings = [f for e in all_entries for f in e.findings if not f.get("dismissed")]

        from dast.tools.findings_tools import semantic_finding_key
        _sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        # Collapse duplicate findings by semantic key, keeping the best representative
        # (confirmed beats unconfirmed, then higher severity) — same rule as
        # findings_tools._dedup_rows so the dashboard count/severity match the tool.
        _best: dict = {}
        for e in all_entries:
            for f in e.findings:
                if not f.get("title"):
                    continue
                if f.get("dismissed"):
                    continue
                key = semantic_finding_key({
                    "title": f.get("title", ""), "host": e.host,
                    "path": e.path, "url": e.url,
                    "attack_type": f.get("attack_type", ""),
                    "cwe": f.get("cwe", ""), "parameter": f.get("parameter", ""),
                })
                row = {
                    "title":        f.get("title", ""),
                    "severity":     f.get("severity", "info"),
                    "cwe":          f.get("cwe", ""),
                    "host":         e.host,
                    "path":         e.path,
                    "entry_id":     e.id,
                    "validated_by": f.get("validated_by") or [],
                    "validated_at": f.get("validated_at"),
                    "_confirmed":   bool(f.get("confirmed")),
                }
                prev = _best.get(key)
                if prev is None:
                    _best[key] = row
                    continue
                if row["_confirmed"] and not prev["_confirmed"]:
                    _best[key] = row
                elif row["_confirmed"] == prev["_confirmed"]:
                    if (_sev_rank.get(row["severity"], 4)
                            < _sev_rank.get(prev["severity"], 4)):
                        _best[key] = row
        _recent_deduped = list(_best.values())
        for _r in _recent_deduped:
            _r.pop("_confirmed", None)

        sev_counts: dict = {}
        for f in _recent_deduped:
            sev = f.get("severity", "info")
            sev_counts[sev] = sev_counts.get(sev, 0) + 1

        recent = sorted(_recent_deduped, key=lambda x: _sev_rank.get(x["severity"], 5))[:20]

        # Active scan detection methods — findings produced by agent probing, not passive rules.
        _ACTIVE_METHODS = frozenset({
            "ai", "browser", "time_based", "oob_callback",
            "error_pattern", "file_match", "secret_pattern", "response_diff",
        })

        def _vby_methods(f: dict) -> set:
            """Return validated_by as a set, normalising legacy strings and lists."""
            raw = f.get("validated_by")
            if not raw:
                return set()
            if isinstance(raw, list):
                # Flatten in case a nested list slipped through
                result = set()
                for v in raw:
                    if isinstance(v, str):
                        result.add(v)
                return result
            if isinstance(raw, str):
                return {raw}
            return set()

        ai_scanned   = len([e for e in all_entries if e.scan_result in ("vulnerable", "safe", "error")])
        ai_confirmed = sum(1 for f in all_findings if _vby_methods(f) & _ACTIVE_METHODS and f.get("confirmed"))
        ai_rejected  = sum(1 for e in all_entries if e.scan_result == "safe" and not any(
            _vby_methods(f) & _ACTIVE_METHODS for f in e.findings))
        passive_findings = sum(1 for f in all_findings if "passive" in _vby_methods(f))
        unique_hosts = len({e.host for e in all_entries if e.source not in ("imported", "agent")})

        return {
            "total_requests":   len(all_entries),
            "unique_hosts":     unique_hosts,
            "total_findings":   len(all_findings),
            "sev_counts":       sev_counts,
            "recent_findings":  recent,
            "ai_scanned":       ai_scanned,
            "ai_confirmed":     ai_confirmed,
            "ai_rejected":      ai_rejected,
            "passive_findings": passive_findings,
            "pending_imports":  len(store.pending_import_findings),
        }

    @router.get("/api/hosts")
    async def get_hosts():
        from collections import Counter
        from urllib.parse import urlparse as _up
        counts: Counter = Counter()
        for e in store.all_entries():
            if e.source in ("imported", "out-of-scope"):
                continue
            p = _up(e.url)
            if p.scheme and p.netloc:
                counts[f"{p.scheme}://{p.netloc}"] += 1
        settings = ctx.settings
        result = []
        for base_url, count in counts.most_common():
            in_scope = settings.is_in_scope(base_url + "/") if settings else True
            result.append({"base_url": base_url, "count": count, "in_scope": in_scope})
        return result

    @router.get("/api/entries")
    async def get_entries():
        return [e.to_dict() for e in store.all_entries()]

    @router.get("/api/history/search")
    async def search_history(q: str = ""):
        """Full-text search over URL, headers and bodies of every history entry."""
        ids = await asyncio.to_thread(search_entries, store.all_entries(), q)
        return {"query": q, "ids": ids}

    @router.get("/api/history/archive/search")
    async def search_archive(q: str = "", host: str = "", run_id: str = "",
                             status: Optional[int] = None, limit: int = 100):
        """Full-text search across the durable archive — every run, not just
        this process. Terms are matched literally (no FTS syntax)."""
        ts = getattr(store, "traffic_store", None)
        if ts is None:
            return JSONResponse({"error": "traffic archive disabled"}, status_code=404)
        settings = getattr(store, "_settings", None)
        rows = await asyncio.to_thread(ts.search, q, host=host, run_id=run_id,
                                       status=status, limit=limit)
        if settings is not None:
            rows = [r for r in rows if settings.is_in_scope(r["url"])]
        return {"results": rows, "stats": ts.stats()}

    @router.get("/api/history/archive/runs")
    async def archive_runs():
        ts = getattr(store, "traffic_store", None)
        if ts is None:
            return JSONResponse({"error": "traffic archive disabled"}, status_code=404)
        return {"runs": await asyncio.to_thread(ts.runs), "stats": ts.stats()}

    @router.get("/api/history/archive/{archive_id}")
    async def archive_entry(archive_id: int):
        ts = getattr(store, "traffic_store", None)
        if ts is None:
            return JSONResponse({"error": "traffic archive disabled"}, status_code=404)
        rec = await asyncio.to_thread(ts.get, archive_id)
        settings = getattr(store, "_settings", None)
        if rec is None or (settings is not None and not settings.is_in_scope(rec["url"])):
            return JSONResponse({"error": "not found"}, status_code=404)
        return rec

    @router.post("/api/history/import/har")
    async def import_history_har(request: "Request"):
        """Import a HAR 1.2 file into the history (4-G): ≤256 MiB body,
        streamed in batches of 500 entries (bounded memory), per-entry errors
        counted (never fatal), deterministic keys for de-dup, no match&replace
        applied. Imported rows carry source 'imported'."""
        try:
            offset = max(0, int(request.query_params.get("offset", "0")))
        except ValueError:
            offset = 0

        raw = await request.body()
        if len(raw) > 256 * 1024 * 1024:
            return JSONResponse({"error": "HAR file too large (256 MiB cap)"}, status_code=413)

        # Streaming import (4-G): batches of 500 entries decoded incrementally —
        # bounded memory, so files far beyond the old 32 MiB/2000-entry caps
        # import fine. Idempotency (har_key) applies per batch.
        from dast.proxy.har_import import import_har_incremental
        imported = 0
        failed = 0
        errors: list = []
        total_entries = 0
        truncated = False
        try:
            for batch, stats in import_har_incremental(raw, offset=offset):
                existing_keys = {e.import_key for e in store.all_entries()
                                 if e.import_key}
                for pl in batch:
                    if pl["har_key"] in existing_keys:
                        continue
                    eid = store.new_entry(pl["method"], pl["url"],
                                          pl["request_headers"],
                                          pl["request_body"] or None,
                                          source="imported")
                    if eid:
                        entry = store.get_entry(eid)
                        if entry is not None:
                            entry.import_key = pl["har_key"]
                        store.complete_entry(eid, status=pl["response_status"],
                                             response_headers=pl["response_headers"],
                                             response_body=pl["response_body"],
                                             duration_ms=0.0)
                imported += len(batch)
                failed += stats["failed"]
                errors.extend(stats["errors"][:10])
                total_entries = stats["total_entries"]
                truncated = truncated or stats["truncated"]
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        stats = {"imported": imported, "failed": failed, "errors": errors[:50],
                 "total_entries": total_entries, "truncated": truncated,
                 "next_offset": None,  # streaming consome o doc inteiro numa chamada
                 "skipped": 0}
        return {"ok": True, **stats}

    # ── scan-output import: nmap XML / nuclei JSONL (6-A-2) ──────────────────
    def _store_scan_output_entry(pl: dict, finding: dict | None):
        """Persist one imported scan-output payload as a synthetic entry and
        queue it for the active-scan pipeline (the deterministic agents — and
        through them the 5-C attack sub-agents — verify it live)."""
        import time as _time
        import uuid as _uuid
        from urllib.parse import urlparse as _urlparse

        from dast.proxy.session_store import ProxyEntry

        parsed = _urlparse(pl["url"])
        entry = ProxyEntry(
            id=f"import-{int(_time.time() * 1000)}-{_uuid.uuid4().hex[:8]}",
            method="GET", url=pl["url"], host=parsed.netloc,
            path=parsed.path or "/", request_headers={}, request_body=None,
            response_status=None, source="imported",
        )
        entry.import_key = pl["key"]
        if finding:
            entry.findings.append(dict(finding))
        store.add_synthetic_entry(entry, notify=False)
        entry.queued_for_scan = True
        if scan_queue_state:
            scan_queue_state.enqueue(entry.id, entry.method, entry.url,
                                     entry.host, operation="")
        return entry.id

    async def _import_scan_output(kind: str, request):
        raw = await request.body()
        if len(raw) > 64 * 1024 * 1024:
            return JSONResponse(
                {"error": f"{kind} file too large (64 MiB cap)"}, status_code=413)
        try:
            text = raw.decode("utf-8", errors="replace")
            if kind == "nmap":
                from dast.importers.scan_output_import import import_nmap_xml
                parsed = import_nmap_xml(text)
            else:
                from dast.importers.scan_output_import import import_nuclei_jsonl
                parsed = import_nuclei_jsonl(text)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

        existing_keys = {e.import_key for e in store.all_entries() if e.import_key}
        added = 0
        for pl in parsed.get("entries", []):
            if pl["key"] in existing_keys:
                continue
            entry_id = _store_scan_output_entry(pl, pl.get("finding"))
            if entry_id:
                existing_keys.add(pl["key"])
                added += 1
                if scan_queue is not None:
                    await scan_queue.put(entry_id)

        stats = parsed.get("stats", {})
        out = {"ok": True, "kind": kind, "parsed": len(parsed.get("entries", [])),
               "added": added, "errors": stats.get("errors", []),
               "skipped_over_cap": stats.get("skipped_over_cap", 0)}
        if kind == "nmap":
            out["other_services"] = parsed.get("other_services", [])[:50]
        return out

    @router.post("/api/history/import/nmap")
    async def import_history_nmap(request: "Request"):
        """Import an nmap XML output (-oX): every open HTTP(S) service becomes an
        imported GET entry queued for active scanning; non-HTTP services are
        returned as context. Idempotent via deterministic import keys (6-A-2)."""
        return await _import_scan_output("nmap", request)

    @router.post("/api/history/import/nuclei")
    async def import_history_nuclei(request: "Request"):
        """Import nuclei JSONL output (-json): each finding becomes an imported
        stub (import_status='queued') on a synthetic entry queued for the scan
        pipeline — frieren VERIFIES the external finding live. Idempotent via
        deterministic import keys (6-A-2)."""
        return await _import_scan_output("nuclei", request)

    @router.get("/api/history/export/har")
    async def export_history_har():
        """Download the in-scope history as a HAR 1.2 file (3-I). Stable (ts, id)
        order; caps of 1000 entries / 20 MiB raw / 31 MiB marshalled with
        never-silent truncation reporting (X-DAST-HAR-* headers + log fields)."""
        import json as _json

        from dast.proxy.har_export import entries_to_har, truncation_headers

        entries = sorted(store.in_scope_entries(),
                         key=lambda e: (getattr(e, "ts", 0.0), getattr(e, "id", "")))
        log, truncation = entries_to_har(entries)
        payload = _json.dumps(log, ensure_ascii=False).encode("utf-8")
        return Response(
            content=payload,
            media_type="application/json; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="dast-history.har"',
                **truncation_headers(truncation, len(log["log"]["entries"]), len(entries)),
            },
        )

    @router.get("/api/entry/{entry_id}")
    @router.get("/api/entries/{entry_id}")
    async def get_entry(entry_id: str):
        # The list endpoint is /api/entries (plural); accept the consistent
        # plural detail path too so /api/entries/{id} no longer 404s.
        e = store.get_entry(entry_id)
        if not e:
            return JSONResponse({"error": "not found"}, status_code=404)
        return e.to_dict(include_bodies=True)

    @router.post("/api/replay/{entry_id}")
    async def replay_entry(entry_id: str, body: Optional[dict] = None):
        """Re-send a captured request THROUGH the MITM proxy (3-I mini-Repeater).

        Unlike /api/repeater/send (httpx direct, no history), the replay goes out
        proxy-routed so it is RECORDED in history with source 'replay', the
        operator's match&replace rules apply (attributed via rewritten_by), and
        the cookie jar stays in the loop. The rebuilt request comes from the raw
        stored fields (no lossy to_dict roundtrip); hop-by-hop/computed headers
        and the scanner's internal headers are stripped."""
        import time as _time

        import httpx

        entry = store.get_entry(entry_id)
        if not entry:
            return JSONResponse({"error": "not found"}, status_code=404)
        opts = body or {}
        req_body = entry.request_body or b""
        if len(req_body) > 8 * 1024 * 1024:
            return JSONResponse(
                {"error": "request body too large to replay (8 MiB cap)"}, status_code=413)

        from dast.proxy.api.http_utils import strip_recomputed_headers
        from dast.proxy.internal_auth import with_proxy_auth

        headers = strip_recomputed_headers(dict(entry.request_headers or {}))
        for _internal in ("x-dast-source", "x-dast-crawler", "x-dast-payload"):
            headers.pop(_internal, None)
        if opts.get("fresh_cookie"):
            try:
                from dast.proxy.auth_headers import freshest_cookie_header_for_host
                fresh = freshest_cookie_header_for_host(store, entry.host)
                if fresh:
                    old = headers.get("cookie")
                    headers["cookie"] = f"{old}; {fresh}" if old else fresh
            except Exception as exc:
                logger.debug("replay fresh-cookie lookup failed", host=entry.host, error=str(exc))
        headers["x-dast-source"] = "replay"

        # Route through our own MITM listener when the runner is wired; direct
        # send otherwise (recorded=false, ARTEX semantics).
        runner = getattr(ctx, "runner", None)
        proxy_port = getattr(runner, "_proxy_port", None) if runner is not None else None
        proxy_url = f"http://127.0.0.1:{proxy_port}" if proxy_port else None

        started = _time.monotonic()
        try:
            async with httpx.AsyncClient(
                # The credential proves the "replay" tag is Frieren's (internal_auth).
                proxy=with_proxy_auth(proxy_url), verify=False,
                follow_redirects=bool(opts.get("follow_redirects", False)),
                timeout=60.0,
            ) as client:
                resp = await client.request(
                    entry.method, entry.url, headers=headers,
                    content=req_body if req_body else None,
                )
        except httpx.HTTPError as exc:
            return JSONResponse({"error": f"replay failed: {str(exc)[:200]}"}, status_code=502)
        duration_ms = (_time.monotonic() - started) * 1000.0

        raw = resp.content or b""
        truncated = len(raw) > 2 * 1024 * 1024
        text = raw[:2 * 1024 * 1024].decode("utf-8", errors="replace")
        # The proxy pipeline recorded the replay — surface the fresh entry id
        # (last matching 'replay' entry for this URL) so the UI can jump to it.
        new_entry_id = None
        try:
            candidates = [e for e in store.all_entries()
                          if getattr(e, "source", "") == "replay" and e.url == entry.url]
            if candidates:
                new_entry_id = max(candidates, key=lambda e: e.ts).id
        except Exception:
            new_entry_id = None
        return {
            "ok": True,
            "status": resp.status_code,
            "headers": {k: v for k, v in resp.headers.items()},
            "body": text,
            "truncated": truncated,
            "duration_ms": round(duration_ms, 1),
            "recorded": proxy_url is not None,
            "replayed_from": entry_id,
            "entry_id": new_entry_id,
        }

    @router.post("/api/form-replay/{entry_id}")
    @router.post("/api/entries/{entry_id}/form-replay")
    async def form_replay_entry(entry_id: str, body: Optional[dict] = None):
        """Stateful multi-step form workflow replay from the Dashboard / REST API.

        Refreshes single-use CSRF tokens and cookies from the hosting form page,
        optionally re-executes an upstream chunked/file upload pre-step (binding
        fresh ``tmpname``/upload IDs), applies optional ``mutations``, and preserves
        exact baseline wire encoding (including ``double-url-encoded`` ``%3D``/``%26``).
        """
        import time as _time
        from urllib.parse import urlparse as _up
        import httpx

        from dast.chains.form_replay import execute_form_replay
        from dast.proxy.internal_auth import with_proxy_auth
        from dast.scanners.redirect_guard import redirect_guard

        entry = store.get_entry(entry_id)
        if not entry:
            return JSONResponse({"error": "not found"}, status_code=404)

        opts = body or {}
        runner = getattr(ctx, "runner", None)
        proxy_port = getattr(runner, "_proxy_port", None) if runner is not None else None
        proxy_url = f"http://127.0.0.1:{proxy_port}" if proxy_port else None

        def _in_scope(url: str) -> bool:
            if ctx.settings is None:
                return True
            return bool(ctx.settings.is_in_scope(url))

        host_name = (_up(entry.url).hostname or "").lower()
        initial_cookies = {}
        try:
            for c in (store.get_cookies_for_host(host_name) or []):
                if c.get("name"):
                    initial_cookies[c["name"]] = c.get("value", "")
        except Exception:
            initial_cookies = {}

        follow_submit = bool(opts.get("follow_redirects", False))

        async def _sender(method: str, url: str, headers: dict, body_bytes: Optional[bytes]):
            req_headers = dict(headers or {})
            req_headers["x-dast-source"] = "replay"
            known_ids = {e.id for e in store.entries_newest_first()}
            follow = True if method.upper() == "GET" else follow_submit
            async with httpx.AsyncClient(
                proxy=with_proxy_auth(proxy_url) if proxy_url else None,
                verify=False,
                follow_redirects=follow,
                timeout=30.0,
                event_hooks=redirect_guard(),
            ) as client:
                resp = await client.request(
                    method, url, headers=req_headers, content=body_bytes
                )
            resp_headers: dict = {}
            set_cookies = []
            for hop in [*list(getattr(resp, "history", None) or []), resp]:
                for k, v in hop.headers.multi_items():
                    if k.lower() == "set-cookie":
                        set_cookies.append(v)
            for k, v in resp.headers.multi_items():
                if k.lower() != "set-cookie":
                    resp_headers[k] = v
            if set_cookies:
                resp_headers["set-cookie"] = ", ".join(set_cookies)
            resolved_id = store.resolve_sent_entry_id(url, method, known_ids) if proxy_url else None
            return resp.status_code, resp_headers, resp.text, resolved_id

        started = _time.monotonic()
        result = await execute_form_replay(
            sender=_sender,
            is_in_scope=_in_scope,
            store=store,
            entry_id=entry_id,
            mutations=opts.get("mutations") if isinstance(opts.get("mutations"), dict) else None,
            query_mutations=opts.get("query_mutations") if isinstance(opts.get("query_mutations"), dict) else None,
            header_mutations=opts.get("header_mutations") if isinstance(opts.get("header_mutations"), dict) else None,
            form_url=str(opts["form_url"]).strip() if opts.get("form_url") else None,
            refresh_csrf=bool(opts.get("refresh_csrf", True)),
            upload_entry_id=str(opts["upload_entry_id"]).strip() if opts.get("upload_entry_id") else None,
            refresh_upload=opts.get("refresh_upload") if isinstance(opts.get("refresh_upload"), bool) else None,
            upload_file=opts.get("upload_file") if isinstance(opts.get("upload_file"), dict) else None,
            encoding=str(opts.get("encoding") or "auto").lower(),
            initial_cookies=initial_cookies,
        )
        result["duration_ms"] = round((_time.monotonic() - started) * 1000.0, 1)
        if not result.get("ok"):
            return JSONResponse(result, status_code=400)
        return result

    @router.get("/api/reproduce/{entry_id}")
    async def reproduce_entry(entry_id: str):
        """
        Serve an HTML page that reproduces a captured request as a real browser
        navigation — GET redirects immediately, POST auto-submits a form. Both
        run in the browser's own tab, so session cookies (including SameSite)
        are sent exactly as they would be for a normal click-through, which a
        fetch()-from-JS or copy-paste cURL cannot replicate for CSRF-style PoCs.
        """
        e = store.get_entry(entry_id)
        if not e:
            return JSONResponse({"error": "not found"}, status_code=404)
        html = _build_reproduce_html(e.to_dict(include_bodies=True))
        logger.info("reproduce-in-browser page served", entry_id=entry_id, method=e.method, url=e.url)
        return HTMLResponse(content=html)

    @router.post("/api/scan")
    async def queue_scan(body: dict):
        import re as _re
        import json as _json

        if body.get("scan_all"):
            entries = [e for e in store.all_entries() if not e.queued_for_scan]
        else:
            ids = body.get("ids", [])
            entries = [store.get_entry(i) for i in ids if store.get_entry(i)]

        queued = 0
        for e in entries:
            if e and not e.queued_for_scan:
                e.queued_for_scan = True
                # Explicit user action — allow a deliberate re-scan by bypassing
                # dedup. This does NOT bypass the ai_mode gate: active agents are
                # the AI feature, so with AI mode off the scan worker skips this
                # entry (only passive plugins ran on the wire). It also does not
                # bypass scope. The worker enforces both.
                e.ai_queued = True
                if scan_queue_state:
                    operation = ""
                    if e.request_body:
                        try:
                            body_text = e.request_body.decode("utf-8", errors="replace")
                            data = _json.loads(body_text)
                            if isinstance(data, dict) and "query" in data:
                                op = data.get("operationName")
                                if op:
                                    operation = str(op)
                                else:
                                    m = _re.search(r'\b(query|mutation|subscription)\s+(\w+)', data.get("query", ""))
                                    if m:
                                        operation = f"{m.group(1)} {m.group(2)}"
                        except Exception as exc:
                            logger.debug("failed to extract GraphQL operation while enqueueing scan", error=str(exc))
                    scan_queue_state.enqueue(e.id, e.method, e.url, e.host, operation=operation)
                await scan_queue.put(e.id)
                queued += 1

        return {"queued": queued}

    @router.get("/api/scan-queue")
    async def get_scan_queue():
        if not scan_queue_state:
            return {"paused": False, "pending": [], "running": [], "completed": [],
                    "pending_count": 0, "running_count": 0, "completed_count": 0}
        return {**scan_queue_state.to_dict(), "window": scan_window.status()}

    @router.post("/api/scan-queue/pause")
    async def pause_scan_queue():
        if scan_queue_state:
            scan_queue_state.pause()
        return {"ok": True, "paused": True}

    @router.post("/api/scan-queue/resume")
    async def resume_scan_queue():
        if scan_queue_state:
            scan_queue_state.resume()
        return {"ok": True, "paused": False}

    @router.post("/api/scan-queue/cancel")
    async def cancel_scan_item(body: dict):
        entry_id = str(body.get("id", "")).strip()
        if scan_queue_state and entry_id:
            scan_queue_state.cancel(entry_id)
        return {"ok": True}

    @router.post("/api/scan-queue/stop")
    async def stop_running_scan(body: dict):
        entry_id = str(body.get("id", "")).strip()
        stopped = False
        if scan_queue_state and entry_id:
            stopped = scan_queue_state.stop_running(entry_id)
        return {"ok": True, "stopped": stopped}

    @router.post("/api/scan-queue/cancel-all")
    async def cancel_all_pending():
        if scan_queue_state:
            scan_queue_state.cancel_all_pending()
        return {"ok": True}

    @router.post("/api/scan-queue/clear-completed")
    async def clear_completed():
        if scan_queue_state:
            scan_queue_state.completed.clear()
            scan_queue_state.clear_cancelled()
        return {"ok": True}

    @router.post("/api/manual/send-to-ai")
    async def manual_send_to_ai(body: dict):
        entry_id = str(body.get("entry_id", "")).strip()
        note = str(body.get("note", "")).strip()
        entry = store.get_entry(entry_id)
        if not entry:
            logger.warning("manual send-to-ai: entry not found", entry_id=entry_id)
            return JSONResponse({"error": "entry not found"}, status_code=404)
        entry.ai_queued = True
        entry.manual_note = note or None
        if not entry.queued_for_scan:
            entry.queued_for_scan = True
            if scan_queue_state:
                scan_queue_state.enqueue(entry.id, entry.method, entry.url, entry.host)
            await scan_queue.put(entry.id)
            logger.info(
                "manual send-to-ai: enqueued for scan",
                entry_id=entry.id,
                method=entry.method,
                url=entry.url,
                has_note=bool(note),
            )
        else:
            logger.info(
                "manual send-to-ai: entry already queued, note updated",
                entry_id=entry.id,
                has_note=bool(note),
            )
        store._notify(entry)
        return {"ok": True, "entry_id": entry_id}

    @router.post("/api/findings/validate")
    async def validate_finding_with_ai(body: dict):
        """
        Run the Red-Team Validator on a specific finding that was detected by
        pattern/passive means and has not yet been validated by the LLM.

        Body: { entry_id, finding_index }
        Returns: { confirmed, confidence, reasoning, validated_by }
        """
        from dast.ai.agent_base import AgentFinding
        from dast.scanners.active_checks import CheckTarget
        from dast.ai import red_team

        entry_id = str(body.get("entry_id", "")).strip()
        finding_index = body.get("finding_index")
        if finding_index is None:
            return JSONResponse({"error": "finding_index required"}, status_code=400)

        entry = store.get_entry(entry_id)
        if not entry:
            return JSONResponse({"error": "entry not found"}, status_code=404)

        findings = entry.findings or []
        try:
            fidx = int(finding_index)
            finding_dict = findings[fidx]
        except (IndexError, TypeError, ValueError):
            return JSONResponse({"error": "finding not found"}, status_code=404)

        # Reconstruct a minimal AgentFinding from the stored dict
        af = AgentFinding(
            title=finding_dict.get("title", ""),
            severity=finding_dict.get("severity", "medium"),
            cwe=finding_dict.get("cwe", ""),
            attack_type=finding_dict.get("attack_type", ""),
            evidence=finding_dict.get("evidence", ""),
            payload=finding_dict.get("payload", ""),
            parameter=finding_dict.get("parameter", ""),
            url=entry.url,
            request_method=entry.method,
            reasoning=finding_dict.get("reasoning", ""),
            raw_response_snippet=finding_dict.get("snippet", ""),
        )

        # Build a minimal CheckTarget from the entry
        from urllib.parse import urlparse, parse_qs
        _parsed = urlparse(entry.url)
        _params = [
            {"name": k, "location": "query", "value": v[0]}
            for k, v in parse_qs(_parsed.query).items()
        ]
        target = CheckTarget(
            method=entry.method,
            url=entry.url,
            headers=dict(entry.request_headers or {}),
            body=entry.request_body.decode("utf-8", errors="replace") if entry.request_body else None,
            params=_params,
        )

        # Attach app/threat-model hints if available
        if store.discovery_engine:
            host = entry.host
            profile = store.discovery_engine.get_app_profile(host)
            if profile:
                hint = profile.to_coordinator_hint() if hasattr(profile, "to_coordinator_hint") else ""
                if hint:
                    target.app_profile_hint = hint
            threat = store.discovery_engine.get_threat_model(host)
            if threat:
                hint = threat.to_validator_hint() if hasattr(threat, "to_validator_hint") else ""
                if hint:
                    target.threat_model_hint = hint

        confidence_threshold = ctx._scan_cfg.get("confidence_threshold", 0.5)

        confirmed, confidence, reasoning = await red_team.validate(
            finding=af,
            target=target,
            confidence_threshold=confidence_threshold,
        )

        # Update the stored finding in-place
        vby = finding_dict.get("validated_by", "pattern")
        existing = vby if isinstance(vby, list) else [vby]
        if "ai" not in existing:
            existing.append("ai")
        finding_dict["validated_by"] = existing
        finding_dict["confirmed"] = confirmed
        finding_dict["confidence"] = round(confidence, 3)
        if reasoning:
            finding_dict["reasoning"] = reasoning

        store._notify(entry)

        return {
            "ok": True,
            "confirmed": confirmed,
            "confidence": round(confidence, 3),
            "reasoning": reasoning,
            "validated_by": existing,
        }

    @router.get("/api/mode")
    async def get_mode():
        return {"ai_mode": store.ai_mode}

    @router.post("/api/mode")
    async def set_mode(body: dict):
        store.ai_mode = bool(body.get("ai_mode", False))
        return {"ai_mode": store.ai_mode}

    @router.post("/api/clear")
    async def clear():
        store.clear()
        return {"ok": True}

    return router
