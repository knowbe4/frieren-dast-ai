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
from typing import Callable, Dict, Tuple
from urllib.parse import parse_qsl, urlsplit

from tests.unit.query_injection_lab import PEOPLE, FilterError, XpathError, ldap_escape, ldap_match, xpath_people

PORT = 5055
PASSWORD = "correct horse"
Fields = Dict[str, object]
Answer = Tuple[int, str, str]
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


def shop(_fields: Fields, fixed: bool) -> Answer:
    config = "{cdn: '/static/'}" if fixed else "window.shopConfig || {cdn: '/static/'}"
    return _page(f"<h1>Shop</h1><script>{_LOADER % config}</script>")


ROUTES: Dict[str, Callable[[Fields, bool], Answer]] = {
    "directory": directory, "register": register, "orders": orders, "sign-in": sign_in, "shop": shop,
}


def answer(path: str, fields: Fields) -> Answer:
    version, _, name = path.strip("/").partition("/")
    if version in ("open", "fixed") and name in ROUTES:
        return ROUTES[name](fields, version == "fixed")
    return _page("<p>Not found</p>", 404)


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
        status, content_type, text = answer(url.path, fields)
        data = text.encode()
        self.send_response(status)
        self.send_header("content-type", content_type)
        self.send_header("content-length", str(len(data)))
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
