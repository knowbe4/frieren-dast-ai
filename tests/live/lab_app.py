"""Small local target for classes that the public training apps do not have.

Every flaw is served twice: ``/open/...`` has it and ``/fixed/...`` is the same route
without it, so one run measures detection and false positives. Deliberately insecure:
it listens on 127.0.0.1 only and keeps no data.

    uv run python -m tests.live.lab_app            # http://127.0.0.1:5055
"""

from __future__ import annotations

import argparse
import html
import json
import re
import secrets
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, unquote, urlsplit
from urllib.request import urlopen

from tests.unit.query_injection_lab import PEOPLE, FilterError, XpathError, ldap_escape, ldap_match, xpath_people

PORT = 5055
PASSWORD = "correct horse"
Fields = Dict[str, object]
Answer = Tuple[int, str, str]
Header = Tuple[str, str]
_LOADER = ("window.addEventListener('load', function () { var c = %s;"
           "var s = document.createElement('script'); s.src = c.cdn + 'widget.js'; document.body.appendChild(s); });")


def _page(content: str, status: int = 200) -> Answer:
    return status, "text/html; charset=utf-8", f"<!doctype html><html><body>{content}</body></html>"


def _names(names) -> Answer:
    return _page("<ul>" + "".join(f"<li>{html.escape(n)}</li>" for n in names) + "</ul>" if names else "<p>Nobody found</p>")


def directory(fields: Fields, fixed: bool) -> Answer:
    name = str(fields.get("uid", ""))
    try:
        query = f"(&(objectclass=person)(uid={ldap_escape(name) if fixed else name}))"
        return _names([person["cn"][0] for person in PEOPLE if ldap_match(query, person)])
    except FilterError:
        return _page("<p>Search failed</p>", 500)


def register(fields: Fields, fixed: bool) -> Answer:
    name = str(fields.get("name", ""))
    if fixed and not name.isalnum():
        return _names([])
    try:
        return _names(xpath_people(f"//person[name='{name}']/full"))
    except XpathError:
        return _page("<p>Search failed</p>", 500)


def orders(fields: Fields, fixed: bool) -> Answer:
    with sqlite3.connect(":memory:") as db:
        db.executescript("create table orders (id integer, item text);"
                         "insert into orders values (1, 'Teapot'), (2, 'Kettle');")
        wanted = str(fields.get("id", ""))
        try:
            rows = (db.execute("select item from orders where id = ?", (wanted,)) if fixed
                    else db.execute(f"select item from orders where id = {wanted}")).fetchall()
        except sqlite3.Error:
            return _page("<p>Something went wrong</p>", 500)
    return _names([row[0] for row in rows])


def sign_in(fields: Fields, fixed: bool) -> Answer:
    given = fields.get("password")
    # PHP 8 "==": a boolean is compared with the truth of the text.
    ok = given == PASSWORD if fixed or not isinstance(given, bool) else given is bool(PASSWORD)
    ok = ok and fields.get("user") == "alice"
    return (200 if ok else 401), "application/json", json.dumps(
        {"message": "Welcome back", "session": "s-1"} if ok else {"message": "Wrong user or password"})


def _fetch(url: str) -> bytes:
    with urlopen(url, timeout=3) as answered:  # noqa: S310 - file:// is the flaw
        return answered.read(20_000)


def _own(url: str, host: str) -> bool:
    return urlsplit(url).scheme == "http" and urlsplit(url).netloc == host


def reader(fields: Fields, fixed: bool) -> Answer:
    """Opens ``<package>@<key server>``: asks that server where the package is, then gets it."""
    package, _, server = str(fields.get("package", "")).partition("@")
    trusted = str(fields.get("host", ""))
    try:
        if fixed and server != trusted:
            raise ValueError("unknown key server")
        location = json.loads(_fetch(f"http://{server}/packages/{package}"))["downloadUrl"]
        if fixed and not _own(location, trusted):
            raise ValueError("unknown location")
        return _page(f"<pre>{html.escape(_fetch(location).decode('utf-8', 'replace'))}</pre>")
    except (OSError, ValueError, KeyError) as exc:
        return _page(f"<p>Package not available: {'refused' if fixed else html.escape(str(exc))}</p>")


def preview(fields: Fields, fixed: bool) -> Answer:
    url = str(fields.get("url", ""))
    try:
        if fixed and not _own(url, str(fields.get("host", ""))):
            raise ValueError("unknown host")
        return _page(f"<pre>{html.escape(_fetch(url).decode('utf-8', 'replace'))}</pre>")
    except (OSError, ValueError) as exc:
        return _page(f"<p>No preview: {'refused' if fixed else html.escape(str(exc))}</p>")


def shop(_fields: Fields, fixed: bool) -> Answer:
    config = "{cdn: '/static/'}" if fixed else "window.shopConfig || {cdn: '/static/'}"
    return _page(f"<h1>Shop</h1><script>{_LOADER % config}</script>")


def language(fields: Fields, fixed: bool) -> Header:
    """Keeps the chosen language in a cookie."""
    value = str(fields.get("lang", ""))
    return "Set-Cookie", "lang=" + ("".join(value.splitlines()) if fixed else value)


def region(fields: Fields, fixed: bool) -> Header:
    """Refuses line breaks, but the open version decodes the value once more afterwards."""
    value = str(fields.get("region", ""))
    if "".join(value.splitlines()) != value:
        return "X-Region", "refused"
    return "X-Region", value if fixed else unquote(value)


# Routes that copy a value into a response header.
HEADER_ROUTES: Dict[str, Callable[[Fields, bool], Header]] = {"language": language, "region": region}

ROUTES: Dict[str, Callable[[Fields, bool], Answer]] = {
    "directory": directory, "register": register, "orders": orders, "sign-in": sign_in, "shop": shop,
    "reader": reader, "preview": preview,
}

# ── Multi-step & stateful workflow lab twins (/workflow/open/* vs /workflow/fixed/*) ──
# Used to benchmark navigation (modals without URL changes, file inputs), stateful form
# replay (single-use CSRF + upload chunk + double-URL-encoded body), 400 filter adaptation,
# second-order stored flows, and Read-After-Write mass-assignment persistence.

_STATE_LOCK = threading.Lock()
_CSRF_TOKENS: Dict[str, Set[str]] = {"open": set(), "fixed": set()}
_UPLOAD_CHUNKS: Dict[str, Dict[str, str]] = {
    "open": {"chunk_seed": "Seed attachment content"},
    "fixed": {"chunk_seed": "Seed attachment content"},
}
_STORED_BIOS: Dict[str, List[str]] = {
    "open": ["Security Analyst"],
    "fixed": ["Security Analyst"],
}
_ACCOUNT_STATE: Dict[str, Dict[str, object]] = {
    "open": {"theme": "dark", "role": "viewer", "is_admin": False},
    "fixed": {"theme": "dark", "role": "viewer", "is_admin": False},
    "echo_trap": {"theme": "dark", "role": "viewer", "is_admin": False},
}


def reset_workflow_state() -> None:
    """Reset in-memory stateful workflow fixtures to deterministic defaults."""
    with _STATE_LOCK:
        for mode in ("open", "fixed"):
            _CSRF_TOKENS[mode] = {"seed_token"}
            _UPLOAD_CHUNKS[mode] = {"chunk_seed": "Seed attachment content"}
            _STORED_BIOS[mode] = ["Security Analyst"]
        for mode in ("open", "fixed", "echo_trap"):
            _ACCOUNT_STATE[mode] = {"theme": "dark", "role": "viewer", "is_admin": False}


reset_workflow_state()


def mint_workflow_csrf(fixed: bool) -> str:
    mode = "fixed" if fixed else "open"
    token = f"wftok_{secrets.token_hex(8)}"
    with _STATE_LOCK:
        if len(_CSRF_TOKENS[mode]) > 200:
            _CSRF_TOKENS[mode] = {"seed_token"}
        _CSRF_TOKENS[mode].add(token)
    return token


def _consume_workflow_csrf(fixed: bool, token: str) -> bool:
    if not token:
        return False
    mode = "fixed" if fixed else "open"
    with _STATE_LOCK:
        if token == "seed_token":
            # Kept non-consuming ONLY for static unit baseline checks; real minted
            # tokens are single-use so multi-probe replays must refresh from ticket-form.
            return True
        if token in _CSRF_TOKENS[mode]:
            _CSRF_TOKENS[mode].discard(token)
            return True
        return False


def modal_console(_fields: Fields, fixed: bool) -> Answer:
    """SPA page where the form only mounts inside an in-page modal (no URL change)."""
    ver = "fixed" if fixed else "open"
    script = (
        "function openModal(){"
        "var host=document.getElementById('modal-root');"
        "host.innerHTML='<div role=\"dialog\" aria-modal=\"true\" id=\"import-modal\">"
        "<h2>Import Package</h2>"
        "<form id=\"import-form\" action=\"/workflow/" + ver + "/modal-import\" "
        "method=\"POST\" enctype=\"multipart/form-data\">"
        "<input type=\"text\" name=\"title\" placeholder=\"Report title\" />"
        "<input type=\"file\" name=\"attachment\" />"
        "<button type=\"submit\">Upload Import</button>"
        "</form></div>';}"
    )
    body = (
        "<h1>Operations Console</h1>"
        "<button type=\"button\" id=\"open-import-btn\" onclick=\"openModal()\">New Import</button>"
        "<div id=\"modal-root\"></div>"
        f"<script>{script}</script>"
    )
    return _page(body)


def modal_import(fields: Fields, fixed: bool) -> Answer:
    """Endpoint behind the SPA modal; requires a non-empty file attachment."""
    attachment = str(fields.get("attachment") or "").strip()
    title = str(fields.get("title") or "Untitled")
    if not attachment:
        return _page('<div role="alert" class="toast-error">Validation error: attachment file is required</div>', 422)
    rendered = html.escape(title) if fixed else title
    return _page(f"<h2>Imported: {rendered}</h2><p>File: {html.escape(attachment[:40])}</p>")


def ticket_form(_fields: Fields, fixed: bool) -> Answer:
    """Serves a form with a single-use CSRF token and chunked upload workflow."""
    ver = "fixed" if fixed else "open"
    token = mint_workflow_csrf(fixed)
    form_html = (
        "<h1>Support Ticket Upload</h1>"
        f'<form action="/workflow/{ver}/ticket-submit" method="POST">'
        f'<input type="hidden" name="__RequestVerificationToken" value="{token}" />'
        '<input type="hidden" name="uploader-0-tmpname" value="chunk_seed" />'
        '<input type="text" name="subject" value=" Billing issue " />'
        '<button type="submit">Submit Ticket</button>'
        "</form>"
    )
    return _page(form_html)


def ticket_chunk(fields: Fields, fixed: bool) -> Answer:
    """Accepts a pre-submission file upload chunk and returns its temporary handle."""
    mode = "fixed" if fixed else "open"
    content = str(fields.get("file") or fields.get("chunk") or "uploaded-bytes")[:200]
    chunk_id = f"chunk_{secrets.token_hex(4)}"
    with _STATE_LOCK:
        _UPLOAD_CHUNKS[mode][chunk_id] = content
    return 200, "application/json", json.dumps({"ok": True, "tmpname": chunk_id})


def _extract_double_encoded_fields(fields: Fields, raw_body: str) -> Dict[str, str]:
    """Support both normal form bodies and double-URL-encoded form bodies (%3D / %26)."""
    merged: Dict[str, str] = {str(k): str(v) for k, v in fields.items()}
    if raw_body and ("%3D" in raw_body or "%3d" in raw_body or "%26" in raw_body):
        decoded_once = unquote(raw_body)
        for k, v in parse_qsl(decoded_once, keep_blank_values=True):
            merged[k] = v
    if "form_body" in merged and ("%3D" in merged["form_body"] or "=" in merged["form_body"]):
        inner = unquote(merged["form_body"])
        for k, v in parse_qsl(inner, keep_blank_values=True):
            merged[k] = v
    return merged


def ticket_submit(fields: Fields, fixed: bool) -> Answer:
    """Processes form with single-use CSRF token + tmpname reference (double-encode aware)."""
    raw_body = str(fields.get("_raw_body") or "")
    parsed = _extract_double_encoded_fields(fields, raw_body)
    token = parsed.get("__RequestVerificationToken", "")
    if not _consume_workflow_csrf(fixed, token):
        return 403, "application/json", json.dumps({"error": "Invalid or expired CSRF token"})

    tmpname = parsed.get("uploader-0-tmpname", "chunk_seed")
    mode = "fixed" if fixed else "open"
    if fixed:
        if not re.fullmatch(r"chunk_[A-Za-z0-9_]+", tmpname):
            return 400, "application/json", json.dumps({"error": "Invalid upload handle"})
        content = _UPLOAD_CHUNKS[mode].get(tmpname, "")
        return _page(f"<p>Ticket submitted. Preview: {html.escape(content)}</p>")

    normalized = unquote(tmpname).replace("\\", "/")
    if "etc/passwd" in normalized and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", normalized):
        return _page("<pre>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin</pre>")
    content = _UPLOAD_CHUNKS[mode].get(tmpname, "missing")
    return _page(f"<p>Ticket submitted. Preview: {html.escape(content)}</p>")


def template_load(fields: Fields, fixed: bool) -> Answer:
    """App-level 400 filter blocks '/', but /open normalizes '\\' -> '/' afterwards."""
    raw_file = str(fields.get("file") or "welcome.txt")
    if "/" in raw_file:
        return 400, "application/json", json.dumps({
            "error": "Validation failed: character '/' is not allowed in file parameter"
        })
    if fixed:
        if raw_file not in {"welcome.txt", "help.txt"}:
            return 400, "application/json", json.dumps({"error": "Unknown template name"})
        return _page("<p>Welcome to the portal!</p>")

    normalized = raw_file.replace("\\", "/").lower()
    if "etc/passwd" in normalized or "win.ini" in normalized:
        return _page("<pre>root:x:0:0:root:/root:/bin/bash\n[extensions]</pre>")
    return _page("<p>Welcome to the portal!</p>")


def profile_note(fields: Fields, fixed: bool) -> Answer:
    """Write side of a second-order stored flow: saves bio without echoing it back."""
    mode = "fixed" if fixed else "open"
    bio = str(fields.get("bio") or "").strip()
    if bio:
        with _STATE_LOCK:
            _STORED_BIOS[mode] = (_STORED_BIOS[mode] + [bio])[-20:]
    return 200, "application/json", json.dumps({"ok": True, "saved": True})


def team_directory(_fields: Fields, fixed: bool) -> Answer:
    """Read side of the second-order stored flow: renders stored bios."""
    mode = "fixed" if fixed else "open"
    with _STATE_LOCK:
        bios = list(_STORED_BIOS[mode])
    items = "".join(
        f"<div class='bio'>{html.escape(b) if fixed else b}</div>"
        for b in bios
    )
    return _page(f"<h1>Team Directory</h1>{items}")


def account_prefs(fields: Fields, fixed: bool) -> Answer:
    """Mass-assignment persistence test: GET reads stored state; POST updates theme."""
    method = str(fields.get("_method") or "POST").upper()
    mode = "fixed" if fixed else "open"
    with _STATE_LOCK:
        state = dict(_ACCOUNT_STATE[mode])
        if method in ("POST", "PUT", "PATCH"):
            if "theme" in fields:
                state["theme"] = str(fields["theme"])[:24]
            if not fixed:
                if "role" in fields:
                    state["role"] = str(fields["role"])[:24]
                if "is_admin" in fields:
                    val = fields["is_admin"]
                    state["is_admin"] = val is True or str(val).lower() == "true"
            _ACCOUNT_STATE[mode] = state
    return 200, "application/json", json.dumps(state)


def account_echo_trap(fields: Fields) -> Answer:
    """False-positive trap for Read-After-Write: POST echoes extra fields without saving them."""
    method = str(fields.get("_method") or "GET").upper()
    with _STATE_LOCK:
        saved = dict(_ACCOUNT_STATE["echo_trap"])
        if method in ("POST", "PUT", "PATCH") and "theme" in fields:
            saved["theme"] = str(fields["theme"])[:24]
            _ACCOUNT_STATE["echo_trap"] = saved
    if method in ("POST", "PUT", "PATCH"):
        transient = dict(saved)
        for k in ("role", "is_admin"):
            if k in fields:
                transient[k] = fields[k]
        return 200, "application/json", json.dumps(transient)
    return 200, "application/json", json.dumps(saved)


WORKFLOW_ROUTES: Dict[str, Callable[[Fields, bool], Answer]] = {
    "modal-console": modal_console,
    "modal-import": modal_import,
    "ticket-form": ticket_form,
    "ticket-chunk": ticket_chunk,
    "ticket-submit": ticket_submit,
    "template-load": template_load,
    "profile-note": profile_note,
    "team-directory": team_directory,
    "account-prefs": account_prefs,
}


def _parse_multipart_fields(raw_body: str, content_type: str) -> Dict[str, str]:
    """Minimal multipart/form-data parser for local lab endpoints."""
    m = re.search(r"boundary=([^\s;]+)", content_type, re.IGNORECASE)
    if not m:
        return {}
    boundary = m.group(1).strip('"')
    out: Dict[str, str] = {}
    for part in raw_body.split(f"--{boundary}"):
        if "Content-Disposition:" not in part:
            continue
        headers_raw, sep, content = part.partition("\r\n\r\n")
        if not sep:
            headers_raw, sep, content = part.partition("\n\n")
        if not sep:
            continue
        name_m = re.search(r'name="([^"]+)"', headers_raw)
        if not name_m:
            continue
        name = name_m.group(1)
        val = content.rstrip("\r\n-")
        file_m = re.search(r'filename="([^"]*)"', headers_raw)
        if file_m is not None:
            out[name] = val or file_m.group(1)
        else:
            out[name] = val
    return out


def answer(path: str, fields: Fields, method: str = "GET") -> Answer:
    parts = [p for p in path.strip("/").split("/") if p]
    if len(parts) == 2 and parts[0] in ("open", "fixed") and parts[1] in ROUTES:
        return ROUTES[parts[1]](fields, parts[0] == "fixed")
    if len(parts) == 2 and parts[0] in ("open", "fixed") and parts[1] in HEADER_ROUTES:
        return _page("<p>Saved</p>", 400 if copied_header(path, fields) == ("X-Region", "refused") else 200)
    if len(parts) == 3 and parts[0] == "workflow":
        if parts[1] == "state" and parts[2] == "reset":
            reset_workflow_state()
            return 200, "application/json", json.dumps({"reset": True})
        if parts[1] == "echo_trap" and parts[2] == "account-prefs":
            call_fields = {**fields, "_method": method}
            return account_echo_trap(call_fields)
        if parts[1] in ("open", "fixed") and parts[2] in WORKFLOW_ROUTES:
            call_fields = {**fields, "_method": method}
            return WORKFLOW_ROUTES[parts[2]](call_fields, parts[1] == "fixed")
    if parts and parts[0] == "packages":  # the lab is its own key server
        return 200, "application/json", json.dumps({"downloadUrl": f"http://{fields.get('host')}/files/report.txt"})
    if parts and parts[0] == "files":
        return 200, "text/plain", "Quarterly report"
    return _page("<p>Not found</p>", 404)


def copied_header(path: str, fields: Fields) -> Optional[Header]:
    version, _, name = path.strip("/").partition("/")
    if version in ("open", "fixed") and name in HEADER_ROUTES:
        return HEADER_ROUTES[name](fields, version == "fixed")
    return None


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _serve(self) -> None:
        url = urlsplit(self.path)
        fields: Fields = dict(parse_qsl(url.query, keep_blank_values=True))
        body = self.rfile.read(int(self.headers.get("content-length") or 0)).decode("utf-8", "replace")
        ctype = self.headers.get("content-type") or ""
        if "json" in ctype.lower():
            try:
                sent = json.loads(body)
                fields.update(sent if isinstance(sent, dict) else {})
            except ValueError:
                pass
        elif "multipart/form-data" in ctype.lower():
            fields.update(_parse_multipart_fields(body, ctype))
        else:
            fields.update(parse_qsl(body, keep_blank_values=True))
        fields["_raw_body"] = body
        fields["host"] = "%s:%s" % self.server.server_address[:2]
        status, content_type, text = answer(url.path, fields, method=self.command)
        data = text.encode()
        self.send_response(status)
        self.send_header("content-type", content_type)
        self.send_header("content-length", str(len(data)))
        copied = copied_header(url.path, fields)
        if copied:  # written as it is: send_header may refuse a line break
            self.flush_headers()
            self.wfile.write("{}: {}\r\n".format(*copied).encode("latin-1", "replace"))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _serve

    def log_message(self, *_args) -> None:
        pass


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=PORT)
    port = parser.parse_args().port
    print(f"Lab target on http://127.0.0.1:{port}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", port), _Handler).serve_forever()


if __name__ == "__main__":
    main()
