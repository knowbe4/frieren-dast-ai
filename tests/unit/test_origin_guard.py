"""OriginGuardMiddleware — the dashboard must reject cross-site and DNS-rebinding traffic."""

import pytest
from fastapi import FastAPI, WebSocket
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from dast.proxy.api.origin_guard import (
    OriginGuardMiddleware,
    is_allowed_host,
    is_allowed_origin,
    is_foreign_fetch,
)


def _app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(OriginGuardMiddleware)

    @app.get("/api/thing")
    async def read_thing():
        return {"ok": True}

    @app.post("/api/thing")
    async def write_thing():
        return {"ok": True}

    @app.websocket("/ws")
    async def ws_endpoint(ws: WebSocket):
        await ws.accept()
        await ws.send_text("hello")
        await ws.close()

    return app


@pytest.fixture
def client() -> TestClient:
    return TestClient(_app(), base_url="http://127.0.0.1:8088")


class TestHostCheck:
    def test_loopback_hosts_allowed(self):
        allowed = {"127.0.0.1", "localhost", "[::1]"}
        assert is_allowed_host("127.0.0.1:8088", allowed)
        assert is_allowed_host("localhost", allowed)
        assert is_allowed_host("[::1]:8088", allowed)

    def test_rebinding_host_rejected(self, client):
        resp = client.get("/api/thing", headers={"Host": "evil.example.com:8088"})
        assert resp.status_code == 403

    def test_missing_host_rejected(self):
        assert not is_allowed_host(None, {"127.0.0.1"})


class TestOriginCheck:
    def test_same_origin_post_allowed(self, client):
        resp = client.post("/api/thing", headers={"Origin": "http://127.0.0.1:8088"})
        assert resp.status_code == 200

    def test_no_origin_post_allowed(self, client):
        assert client.post("/api/thing").status_code == 200

    def test_cross_origin_text_plain_post_rejected(self, client):
        resp = client.post(
            "/api/thing",
            content='{"content": "x"}',
            headers={"Origin": "https://evil.example.com", "Content-Type": "text/plain"},
        )
        assert resp.status_code == 403

    def test_null_origin_rejected(self):
        assert not is_allowed_origin("null", "127.0.0.1:8088")

    def test_other_local_port_rejected(self):
        assert not is_allowed_origin("http://127.0.0.1:3000", "127.0.0.1:8088")

    def test_cross_origin_get_allowed(self, client):
        # Reads are protected by the browser's same-origin policy; only the Host
        # check applies (CA cert download links etc. must keep working).
        resp = client.get("/api/thing", headers={"Origin": "https://evil.example.com"})
        assert resp.status_code == 200


class TestFetchFromAnotherSite:
    """A page cannot read these answers, but it can time them and see if they fail."""

    @pytest.mark.parametrize("site", ["cross-site", "same-site"])
    @pytest.mark.parametrize("mode", ["no-cors", "cors", "navigate"])
    def test_api_is_refused(self, client, site, mode):
        resp = client.get("/api/thing", headers={"Sec-Fetch-Site": site, "Sec-Fetch-Mode": mode})
        assert resp.status_code == 403

    @pytest.mark.parametrize("site", ["same-origin", "none"])
    def test_own_pages_and_typed_addresses_are_served(self, client, site):
        assert client.get("/api/thing", headers={"Sec-Fetch-Site": site}).status_code == 200

    @pytest.mark.parametrize("path", ["/", "/ca.crt"])
    def test_a_link_may_open_the_dashboard_but_a_page_may_not_embed_it(self, path):
        assert not is_foreign_fetch("cross-site", "navigate", path)
        assert is_foreign_fetch("cross-site", "no-cors", path)


class TestWebSocket:
    def test_same_origin_ws_accepted(self, client):
        with client.websocket_connect("ws://127.0.0.1:8088/ws", headers={"Origin": "http://127.0.0.1:8088"}) as ws:
            assert ws.receive_text() == "hello"

    def test_cross_origin_ws_rejected(self, client):
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("ws://127.0.0.1:8088/ws", headers={"Origin": "https://evil.example.com"}) as ws:
                ws.receive_text()


class TestFrameHeaders:
    """Every dashboard HTTP response forbids framing (clickjacking)."""

    @pytest.fixture
    def framed_client(self) -> TestClient:
        from fastapi.responses import HTMLResponse, PlainTextResponse

        app = _app()

        @app.get("/")
        async def index():
            return HTMLResponse("<html></html>")

        @app.get("/api/with-csp")
        async def with_csp():
            return PlainTextResponse("x", headers={"Content-Security-Policy": "default-src 'self'"})

        @app.get("/api/with-xfo")
        async def with_xfo():
            return PlainTextResponse("x", headers={"X-Frame-Options": "SAMEORIGIN"})

        return TestClient(app, base_url="http://127.0.0.1:8088")

    @staticmethod
    def _assert_no_framing(resp) -> None:
        assert resp.headers["x-frame-options"] == "DENY"
        assert resp.headers["x-content-type-options"] == "nosniff"
        directives = dict(
            part.strip().split(" ", 1) if " " in part.strip() else (part.strip(), "")
            for part in resp.headers["content-security-policy"].split(";")
        )
        assert directives["frame-ancestors"] == "'none'"

    def test_dashboard_csp_limits_what_an_injected_script_can_do(self, framed_client):
        resp = framed_client.get("/")
        policy = resp.headers["content-security-policy"]
        directives = dict(
            part.strip().split(" ", 1) for part in policy.split(";") if part.strip()
        )

        # No plugin content, no <base> redirect, no form or request leaving this origin,
        # and no remote image: each would carry captured traffic to a third party.
        assert directives["object-src"] == "'none'"
        assert directives["base-uri"] == "'self'"
        assert directives["form-action"] == "'self'"
        assert directives["connect-src"] == "'self'"
        assert directives["img-src"] == "'self'"
        for name in ("object-src", "base-uri", "form-action", "connect-src", "img-src"):
            assert "*" not in directives[name]
        # index.html uses inline <script> blocks and onclick= handlers, so script-src is
        # left to the browser default on purpose; see origin_guard's module docstring.
        assert "script-src" not in directives
        assert "default-src" not in directives

    def test_index_page(self, framed_client):
        resp = framed_client.get("/")
        assert resp.status_code == 200
        self._assert_no_framing(resp)

    def test_api_response(self, framed_client):
        resp = framed_client.get("/api/thing")
        assert resp.status_code == 200
        self._assert_no_framing(resp)

    def test_guard_rejection(self, framed_client):
        resp = framed_client.get("/api/thing", headers={"Host": "evil.example.com:8088"})
        assert resp.status_code == 403
        self._assert_no_framing(resp)
        resp = framed_client.post("/api/thing", headers={"Origin": "https://evil.example.com"})
        assert resp.status_code == 403
        self._assert_no_framing(resp)

    def test_existing_csp_is_merged_not_duplicated(self, framed_client):
        resp = framed_client.get("/api/with-csp")
        assert resp.headers.get_list("content-security-policy") == [
            "default-src 'self'; frame-ancestors 'none'"]

    def test_existing_x_frame_options_is_kept(self, framed_client):
        resp = framed_client.get("/api/with-xfo")
        assert resp.headers.get_list("x-frame-options") == ["SAMEORIGIN"]
