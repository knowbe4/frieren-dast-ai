"""The backend the scanner impersonates: what it answers, and what it refuses to hand out."""

from __future__ import annotations

import asyncio
import re

import httpx
import pytest

from dast.scanners.mock_upstream import (
    MockUpstream,
    Plan,
    Reply,
    Step,
    allowed_url,
    register_protocol,
    unregister_protocol,
)

SOAP_CALL = ('<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
             '<GetDownloadLocation xmlns="urn:acme:keys"><id>7</id></GetDownloadLocation></s:Body></s:Envelope>')


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(trust_env=False, timeout=5)


async def test_a_json_answer_carries_the_url_in_the_usual_fields_and_echoes_the_identifier():
    async with MockUpstream() as upstream, _client() as client:
        upstream.plan = Plan(url="file:///etc/passwd", fields={"key": "abc"})
        answer = (await client.get(f"{upstream.url}locate?id=42")).json()
    assert answer["downloadUrl"] == answer["data"]["url"] == answer["items"][0]["DownloadUrl"] == "file:///etc/passwd"
    assert (answer["id"], answer["key"]) == ("42", "abc")
    assert upstream.requests[0].summary == "GET /locate?id=42"


async def test_a_soap_call_gets_the_envelope_of_its_own_operation():
    async with MockUpstream() as upstream, _client() as client:
        upstream.plan = Plan(url="http://127.0.0.1:5985/?a=1&b=2")
        answer = await client.post(upstream.url, content=SOAP_CALL, headers={
            "content-type": "text/xml; charset=utf-8", "SOAPAction": '"urn:acme:keys/GetDownloadLocation"'})
    assert answer.headers["content-type"].startswith("text/xml")
    assert '<GetDownloadLocationResponse xmlns="urn:acme:keys"><GetDownloadLocationResult>' in answer.text
    assert "<DownloadUrl>http://127.0.0.1:5985/?a=1&amp;b=2</DownloadUrl>" in answer.text


async def test_a_stage_url_records_only_its_own_token():
    async with MockUpstream() as upstream, _client() as client:
        first, url = upstream.new_stage()
        second, _ = upstream.new_stage()
        await client.get(url)
        await client.get(f"{upstream.url}stage/unknown")
    assert len(upstream.stages[first]) == 1 and upstream.stages[second] == []


async def test_a_step_changes_the_answer_after_enough_requests():
    async with MockUpstream() as upstream, _client() as client:
        upstream.plan = Plan(url="http://127.0.0.1/ok", steps=(Step("file:///etc/passwd", after_requests=2),))
        seen = [(await client.get(upstream.url)).json()["url"] for _ in range(4)]
    assert seen == ["http://127.0.0.1/ok"] * 2 + ["file:///etc/passwd"] * 2


async def test_a_step_changes_the_answer_after_enough_time():
    async with MockUpstream() as upstream, _client() as client:
        upstream.plan = Plan(url="http://127.0.0.1/ok", steps=(Step("file:///etc/passwd", after_seconds=0.2),))
        before = (await client.get(upstream.url)).json()["url"]
        await asyncio.sleep(0.25)
        after = (await client.get(upstream.url)).json()["url"]
    assert (before, after) == ("http://127.0.0.1/ok", "file:///etc/passwd")


async def test_redirect_status_and_a_whole_body():
    async with MockUpstream() as upstream, _client() as client:
        upstream.plan = Plan(url="http://169.254.169.254/", redirect=True)
        redirected = await client.get(upstream.url)
        upstream.plan = Plan(url="file:///x", body="<a>{{url}}</a>", content_type="text/xml", status=202)
        written = await client.get(upstream.url)
    assert (redirected.status_code, redirected.headers["location"]) == (302, "http://169.254.169.254/")
    assert (written.status_code, written.text) == (202, "<a>file:///x</a>")


async def test_a_product_protocol_can_be_added():
    class Product:
        name = "product"

        def matches(self, request):
            return request.path.startswith("/product")

        def respond(self, request, url, fields):
            return Reply(200, {"content-type": "text/plain"}, f"LOCATION={url}".encode())

    product = Product()
    register_protocol(product)
    try:
        async with MockUpstream() as upstream, _client() as client:
            upstream.plan = Plan(url="file:///etc/passwd")
            assert (await client.get(f"{upstream.url}product")).text == "LOCATION=file:///etc/passwd"
            assert (await client.get(upstream.url)).json()["url"] == "file:///etc/passwd"
    finally:
        unregister_protocol(product)


async def test_a_chunked_body_and_a_tls_handshake_are_recorded():
    async def chunks():
        yield b"one"
        yield b"two"

    async with MockUpstream() as upstream, _client() as client:
        await client.post(upstream.url, content=chunks())
        with pytest.raises(httpx.HTTPError):
            await client.get(upstream.url.replace("http:", "https:"))
    assert upstream.requests[0].body == "onetwo"
    assert upstream.requests[1].tls and upstream.requests[1].summary == "TLS handshake"


async def test_stopping_does_not_wait_for_an_open_connection():
    upstream = MockUpstream()
    await upstream.start()
    _reader, writer = await asyncio.open_connection("127.0.0.1", upstream.port)
    await asyncio.sleep(0.05)
    await asyncio.wait_for(upstream.stop(), 2)
    writer.close()


@pytest.mark.parametrize("url,allowed", [
    ("http://10.0.0.5:81/stage/a", True), ("file:///etc/passwd", True), ("http://127.0.0.1:5985/", True),
    ("http://169.254.169.254/latest/", True), ("http://metadata.google.internal/", True), ("not-a-url", True),
    ("http://evil.example.com/", False), ("http://127.0.0.1.evil.example.com/", False),
    ("http://localhost.evil.example.com/", False), ("//evil.example.com/", False), ("ftp://10.0.0.1/", False),
    ("http://8.8.8.8/", False), ("http://127.0.0.1@evil.example.com/", False),
    ("http://evil.example.com\\@127.0.0.1/", False), ("/\\evil.example.com", False),
    ("https:evil.example.com", False), ("http://127.0.0.1/\r\nX: y", False),
    ("http://10.0.0.5:81@evil.example.com/", False),
])
def test_no_third_party_is_ever_handed_out(url, allowed):
    assert allowed_url(url, "10.0.0.5:81") is allowed


async def test_a_plan_for_a_third_party_is_refused():
    async with MockUpstream() as upstream:
        for plan in (Plan(url="http://evil.example.com/"), Plan(steps=(Step("http://evil.example.com/"),))):
            with pytest.raises(ValueError, match=re.escape("third party")):
                upstream.plan = plan
