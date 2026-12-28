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
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Dict, Optional, Tuple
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


def answer(path: str, fields: Fields) -> Answer:
    version, _, name = path.strip("/").partition("/")
    if version in ("open", "fixed") and name in ROUTES:
        return ROUTES[name](fields, version == "fixed")
    if version in ("open", "fixed") and name in HEADER_ROUTES:
        return _page("<p>Saved</p>", 400 if copied_header(path, fields) == ("X-Region", "refused") else 200)
    if version == "packages":  # the lab is its own key server
        return 200, "application/json", json.dumps({"downloadUrl": f"http://{fields.get('host')}/files/report.txt"})
    if version == "files":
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
        if "json" in (self.headers.get("content-type") or ""):
            try:
                sent = json.loads(body)
                fields.update(sent if isinstance(sent, dict) else {})
            except ValueError:
                pass
        else:
            fields.update(parse_qsl(body, keep_blank_values=True))
        fields["host"] = "%s:%s" % self.server.server_address[:2]
        status, content_type, text = answer(url.path, fields)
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

    do_GET = do_POST = _serve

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
