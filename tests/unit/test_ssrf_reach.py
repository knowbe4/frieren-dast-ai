"""The SSRF agent against real servers: a backend chosen by the caller, file:// and loopback ports.

The vulnerable routes and their fixed twins are those of the live lab, plus a portal in the
shape of the report that motivated this: ``/r/<guid>@<key server>`` and a SOAP answer.
"""

from __future__ import annotations

import re
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import MagicMock
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

import httpx
import pytest

from dast.agents.ssrf_agent import SsrfAgent
from dast.agents.ssrf_sinks import compare_loopback_ports, local_file_in, metadata_structure, read_local_file
from dast.scanners.active_checks import CheckTarget
from dast.scanners.collaborator import CollaboratorService
from tests.live import lab_app

GUID = "6f9619ff-8b86-d011-b42d-00cf4fc964ff"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"


@pytest.fixture(autouse=True)
def _no_llm(monkeypatch):
    async def none(*_args, **_kwargs):
        return None
    monkeypatch.setattr("dast.agents.ssrf_agent.next_payload", none)


@contextmanager
def _serving(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


async def _scan(url: str, params: list, collaborator=None):
    target = CheckTarget(method="GET", url=url, headers={}, body=None, params=params)
    agent = SsrfAgent()
    async with httpx.AsyncClient(trust_env=False, timeout=5) as client:
        if collaborator is not None:
            return agent, await agent.run(target, client, collaborator)
        async with CollaboratorService() as local:
            return agent, await agent.run(target, client, local)


# ── a backend chosen by the caller ─────────────────────────────────────────

async def test_the_url_a_chosen_backend_returns_reads_a_local_file():
    with _serving(lab_app._Handler) as host:
        value = f"{GUID}@{host}"
        _agent, findings = await _scan(f"http://{host}/open/reader?package={value}",
                                       [{"name": "package", "location": "query", "value": value}])
    (finding,) = findings
    assert finding.title == "Local File Read via a URL Returned by a Caller-Chosen Backend (SSRF)"
    assert (finding.severity, finding.bypass_validation, finding.proof_level) == ("critical", True, 4)
    assert f"/packages/{GUID}" in finding.evidence and "file:///etc/passwd" in finding.evidence
    assert "refused" in finding.extracted_data["loopback"].lower()


async def test_the_fixed_reader_gives_nothing():
    with _serving(lab_app._Handler) as host:
        value = f"{GUID}@{host}"
        _agent, findings = await _scan(f"http://{host}/fixed/reader?package={value}",
                                       [{"name": "package", "location": "query", "value": value}])
    assert findings == []


class _Portal(BaseHTTPRequestHandler):
    """``/r/<guid>@<host>``: SOAP call to that host, then a fetch of its DownloadUrl."""

    follows = True
    open = staticmethod(urlopen)

    def do_GET(self) -> None:
        guid, _, server = self.path.rsplit("/", 1)[-1].partition("@")
        text = "The message could not be opened"
        try:
            call = Request(f"http://{server}/KeyServer.asmx", method="POST", headers={
                "content-type": "text/xml", "SOAPAction": '"urn:acme/GetDownloadLocation"'},
                data=(f'<Envelope><Body><GetDownloadLocation xmlns="urn:acme"><id>{guid}</id>'
                      "</GetDownloadLocation></Body></Envelope>").encode())
            with self.open(call, timeout=3) as answered:
                location = re.search(r"<DownloadUrl>(.*?)</DownloadUrl>", answered.read().decode()).group(1)
            if self.follows:
                with urlopen(location, timeout=3) as package:
                    package.read()
                text = "The package is not encrypted with this key"
        except (OSError, ValueError, AttributeError) as exc:
            text = f"Error: {exc}" if self.follows else text
        body = text.encode()
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args) -> None:
        pass


async def test_a_soap_portal_that_names_its_key_server_in_the_path():
    """The file never appears in the answer: the chain is proven, file:// is only suggested."""
    with _serving(_Portal) as host:
        _agent, findings = await _scan(f"http://{host}/r/{GUID}@keys.invalid", [
            {"name": f"{GUID}@keys.invalid", "location": "path", "value": f"{GUID}@keys.invalid", "path_index": 1}])
    (finding,) = findings
    assert finding.title == "Server Fetches a URL Returned by a Caller-Chosen Backend (SSRF)"
    assert (finding.severity, finding.proof_level, finding.proof_step) == ("high", 3, "upstream_url_followed")
    assert "POST /KeyServer.asmx" in finding.evidence
    assert "file:// looks accepted" in finding.evidence and "Confirm it by hand" in finding.evidence
    assert "refused" in finding.evidence
    assert f"{GUID}@127.0.0.1:" in finding.payload


async def test_a_portal_that_only_contacts_the_backend_is_a_smaller_finding():
    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, *_args):
            return None

    class Contacts(_Portal):
        follows = False
        open = staticmethod(build_opener(NoRedirect).open)

    with _serving(Contacts) as host:
        _agent, findings = await _scan(f"http://{host}/r/{GUID}@keys.invalid", [
            {"name": "x", "location": "path", "value": f"{GUID}@keys.invalid", "path_index": 1}])
    (finding,) = findings
    assert finding.title == "Server Contacts a Backend Chosen by the Caller (SSRF)"
    assert (finding.severity, finding.proof_step) == ("medium", "backend_contacted")
    assert not finding.extracted_data


async def test_a_portal_that_follows_the_redirect_of_a_chosen_backend():
    class Redirected(_Portal):
        follows = False

    with _serving(Redirected) as host:
        _agent, findings = await _scan(f"http://{host}/r/{GUID}@keys.invalid", [
            {"name": "x", "location": "path", "value": f"{GUID}@keys.invalid", "path_index": 1}])
    (finding,) = findings
    assert (finding.severity, finding.proof_step) == ("high", "upstream_url_followed")
    assert "in a redirect" in finding.evidence and "file://" not in finding.evidence


async def test_a_remote_target_without_a_public_address_is_noted_not_guessed(monkeypatch):
    sent = []

    async def record(client, method, url, headers, body, **_kwargs):
        sent.append(url)
        return None

    monkeypatch.setattr("dast.agents.ssrf_agent._send", record)
    target = CheckTarget("GET", f"https://portal.acme-corp.com/r/{GUID}@keys.acme-corp.com", {}, None, [])
    agent = SsrfAgent()
    async with CollaboratorService() as local:
        assert await agent.run(target, MagicMock(), local) == []
    assert sent == []
    (observation,) = agent.observations
    assert observation.kind == "backend_selector" and "not tested" in observation.signal


# ── a URL parameter ────────────────────────────────────────────────────────

async def test_a_url_parameter_that_opens_files_and_reaches_loopback():
    with _serving(lab_app._Handler) as host:
        value = f"http://{host}/files/report.txt"
        _agent, findings = await _scan(f"http://{host}/open/preview?url={value}",
                                       [{"name": "url", "location": "query", "value": value}])
    titles = {finding.title: finding for finding in findings}
    file = titles["Local File Read via Server-Side Fetch (file://)"]
    assert file.bypass_validation and file.severity == "critical" and file.payload == "file:///etc/passwd"
    ports = titles["Loopback Port Scan via Server-Side Fetch (SSRF)"]
    assert ports.bypass_validation and "refused" in ports.evidence.lower()
    assert "Server-Side Request Forgery (SSRF)" in titles


async def test_the_fixed_preview_gives_nothing():
    with _serving(lab_app._Handler) as host:
        value = f"http://{host}/files/report.txt"
        _agent, findings = await _scan(f"http://{host}/fixed/preview?url={value}",
                                       [{"name": "url", "location": "query", "value": value}])
    assert findings == []


# ── the proofs, one by one ─────────────────────────────────────────────────

def _answer(text: str, status: int = 200) -> httpx.Response:
    return httpx.Response(status, text=text, request=httpx.Request("GET", "http://t.example/"))


def _server(answers):
    async def fetch(url: str):
        return _answer(answers(url))
    return fetch


@pytest.mark.parametrize("text,name", [
    (PASSWD, "passwd"),
    ('{"data":"root:x:0:0:root:/root:/bin/bash\\ndaemon"}', "passwd"),
    ("##\n# User Database\nroot:*:0:0:System Administrator:/var/root:/bin/sh\n", "passwd"),
    (WIN_INI, "win.ini"),
    ('{"content":"cm9vdDp4OjA6MDpyb290Oi9yb290Oi9iaW4vYmFzaAo="}', "passwd"),
])
def test_file_content_is_recognised(text, name):
    assert local_file_in(text)[0] == name


@pytest.mark.parametrize("text", [
    "could not open file:///etc/passwd", "see the [fonts] section", "root:x:0:0", "file:///C:/Windows/win.ini", ""])
def test_a_mention_of_a_file_is_not_its_content(text):
    assert local_file_in(text) is None


async def test_a_file_the_page_always_shows_is_not_a_read():
    assert await read_local_file(_server(lambda url: PASSWD), "a page") is None      # for a missing file too
    assert await read_local_file(_server(lambda url: PASSWD), PASSWD) is None        # and in the original answer


async def test_a_filter_on_the_text_of_the_scheme_is_passed_by_another_spelling():
    fetch = _server(lambda url: PASSWD if url == "file:/etc/passwd" else "refused")
    assert (await read_local_file(fetch, "")).url == "file:/etc/passwd"
    assert await read_local_file(fetch, "", spellings=False) is None


async def test_an_application_that_refuses_file_urls_and_repeats_them_is_not_a_lead():
    assert await read_local_file(_server(lambda url: f"The address {url} is not allowed"), "") is None


async def test_answers_that_change_by_themselves_are_not_a_lead():
    counter = iter(range(10_000))
    words = ["alpha", "beta", "gamma", "delta", "epsilon"]
    fetch = _server(lambda url: words[next(counter) % 5])
    assert await read_local_file(fetch, "") is None
    assert await compare_loopback_ports(fetch, "") is None


async def test_open_and_closed_ports_are_told_apart_by_the_error():
    def portal(url: str) -> str:
        if ":5985/" in url:
            return "The remote server returned an error: (404) Not Found."
        if url.startswith(("http://", "https://")):
            return "No connection could be made because the target machine actively refused it"
        return "Invalid URI"

    ports = await compare_loopback_ports(_server(portal), "ok")
    assert ports.proven and ports.answering == [5985]
    assert "actively refused" in ports.summary


@pytest.mark.parametrize("portal", [
    lambda url: "Connection refused",                                       # the same words for anything
    lambda url: f"The address {url} is not allowed",
    lambda url: "bad port" if re.search(r":(?:4|6|5985|445|3389)/", url) else "refused",  # only web ports, by number
    lambda url: "ok",
], ids=["canned", "echo", "port-filter", "ignored"])
async def test_ports_are_not_reported_without_a_connection(portal):
    assert await compare_loopback_ports(_server(portal), "ok") is None


async def test_a_port_the_client_blocks_itself_is_not_reported_open():
    # 445/3389 come back with the client's OWN "unsafe port" page (not connection-refused),
    # which differs from the closed ports — but nothing is listening, the client blocked it.
    # No clean refusal signal on the closed ports, so only a wrongly-counted port could flag.
    def portal(url: str) -> str:
        if re.search(r":(?:445|3389)/", url):
            return "net::ERR_UNSAFE_PORT the port number was disallowed"
        return "backend unavailable"
    assert await compare_loopback_ports(_server(portal), "ok") is None


def test_metadata_that_asks_for_its_header_was_reached():
    assert metadata_structure('{"error":"Bad request. Required metadata header not specified"}') \
        == "azure_metadata_header_required"
    assert metadata_structure("http://169.254.169.254/metadata/instance?api-version=2021-02-01") is None
