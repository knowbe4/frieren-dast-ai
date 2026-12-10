"""
The proxy must not relay a non-loopback client into this machine.

When the proxy listener is bound to 0.0.0.0 or a LAN IP, a client on the network
could otherwise ask it for http://127.0.0.1:<dashboard_port>/api/... and reach
the dashboard API from loopback (where the Origin guard trusts it). These tests
run a real ProxyServer on loopback and mark the client as remote by patching
``_is_loopback_peer``; DNS and the host's interface addresses are faked.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import threading

import pytest

from dast.proxy import proxy_server as ps
from dast.proxy.proxy_server import ProxyServer, _RelayGuardBackend, _is_loopback_peer
from dast.proxy.session_store import SessionStore
from dast.scanners import active_checks as ac

_REAL_GETADDRINFO = socket.getaddrinfo
_INTERFACE_IP = "192.0.2.50"
_PUBLIC_IP = "203.0.113.10"


class _FakeDNS:
    """Name -> list of answers; each lookup pops the next answer (the last one
    repeats). An answer of None raises a resolution error."""

    def __init__(self) -> None:
        self.answers: dict[str, list] = {
            "target.example.test": [_PUBLIC_IP],
            "selfie.example.test": ["127.0.0.1"],
            "lan-self.example.test": [_INTERFACE_IP],
        }
        self.blocking: dict[str, threading.Event] = {}

    def __call__(self, host, port, *args, **kwargs):
        if isinstance(host, bytes):   # anyio (httpx) passes the IDNA-encoded name
            host = host.decode("ascii")
        if host in self.blocking:
            self.blocking[host].wait(5)
            raise socket.gaierror(socket.EAI_AGAIN, "timed out")
        try:
            ipaddress.ip_address(str(host).split("%", 1)[0])
            return _REAL_GETADDRINFO(host, port, *args, **kwargs)
        except ValueError:
            pass
        queue = self.answers.get(host)
        if not queue:
            raise socket.gaierror(socket.EAI_NONAME, "unknown host")
        ip = queue.pop(0) if len(queue) > 1 else queue[0]
        if ip is None:
            raise socket.gaierror(socket.EAI_NONAME, "unknown host")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port or 0))]


class _Upstream:
    """Stand-in for the dashboard on 127.0.0.1: records connections and bytes."""

    def __init__(self) -> None:
        self.connections = 0
        self.received = b""
        self.server: asyncio.Server | None = None
        self.port = 0

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._on_client, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def _on_client(self, reader, writer) -> None:
        self.connections += 1
        try:
            data = await reader.readuntil(b"\r\n\r\n")
            self.received += data
            writer.write(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\nconnection: close\r\n\r\ndashboard")
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    async def stop(self) -> None:
        self.server.close()
        await self.server.wait_closed()


class _FakeStream:
    """httpcore network stream for a public target: answers one HTTP request."""

    def __init__(self, ip: str, port: int, log: list) -> None:
        self._addr = (ip, port)
        self._log = log
        self._reply = b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\npublic"

    async def read(self, max_bytes, timeout=None):
        chunk, self._reply = self._reply[:max_bytes], self._reply[max_bytes:]
        return chunk

    async def write(self, buffer, timeout=None):
        self._log.append(bytes(buffer))

    async def aclose(self):
        pass

    async def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        return self

    def get_extra_info(self, info):
        return self._addr if info == "server_addr" else None


class _FakeBackend:
    """Inner httpcore backend: every connect "reaches" ``ip``."""

    def __init__(self, ip: str) -> None:
        self.ip = ip
        self.writes: list = []
        self.connects: list = []

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        self.connects.append((host, port))
        return _FakeStream(self.ip, port, self.writes)

    async def sleep(self, seconds):
        await asyncio.sleep(0)


class _BypassAll:
    def is_bypassed(self, host: str) -> bool:
        return True


@pytest.fixture
def dns(monkeypatch):
    fake = _FakeDNS()
    monkeypatch.setattr(socket, "getaddrinfo", fake)
    monkeypatch.setattr(ac, "_discover_local_interface_ips", lambda: {_INTERFACE_IP})
    ac.reset_local_reserved_ports()
    yield fake
    for event in fake.blocking.values():
        event.set()
    ac.reset_local_reserved_ports()


@pytest.fixture
async def upstream():
    up = _Upstream()
    await up.start()
    ac.register_local_reserved_ports(up.port)   # plays the dashboard port
    yield up
    await up.stop()


@pytest.fixture
def remote_client(monkeypatch):
    monkeypatch.setattr(ps, "_is_loopback_peer", lambda peer: False)


@pytest.fixture
def public_backend(monkeypatch):
    """Route the guarded httpx transport through a fake public target."""
    backend = _FakeBackend(_PUBLIC_IP)
    original = ProxyServer._guarded_transport

    def _patched(self):
        transport = original(self)
        transport._pool._network_backend._inner = backend
        return transport

    monkeypatch.setattr(ProxyServer, "_guarded_transport", _patched)
    return backend


async def _start_proxy(settings=None) -> tuple[ProxyServer, int]:
    proxy = ProxyServer(SessionStore(), ca=None, settings=settings, host="127.0.0.1", port=0)
    await proxy.start()
    return proxy, proxy._server.sockets[0].getsockname()[1]


async def _exchange(port: int, raw: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(raw)
    await writer.drain()
    try:
        return await asyncio.wait_for(reader.read(), timeout=5)
    finally:
        writer.close()


async def _read_response(reader: asyncio.StreamReader) -> bytes:
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
    length = 0
    for line in head.split(b"\r\n"):
        if line.lower().startswith(b"content-length:"):
            length = int(line.split(b":", 1)[1])
    return head + await asyncio.wait_for(reader.readexactly(length), timeout=5)


def _get(url: str, host: str) -> bytes:
    return f"GET {url} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()


# ── remote client to a local destination: refused, nothing forwarded ─────────

@pytest.mark.parametrize("url_host", [
    "127.0.0.1", "0.0.0.0", "localhost", "[::1]", "127.1", "selfie.example.test",
])
async def test_remote_client_absolute_uri_to_local_is_refused(dns, upstream, remote_client, url_host):
    proxy, port = await _start_proxy()
    try:
        resp = await _exchange(port, _get(f"http://{url_host}:{upstream.port}/api/entries",
                                          f"127.0.0.1:{upstream.port}"))
    finally:
        await proxy.stop()
    assert resp.startswith(b"HTTP/1.1 403")
    assert upstream.connections == 0


async def test_spoofed_host_header_does_not_matter(dns, upstream, remote_client):
    proxy, port = await _start_proxy()
    try:
        resp = await _exchange(port, _get(f"http://0.0.0.0:{upstream.port}/api/entries",
                                          "target.example.test"))
    finally:
        await proxy.stop()
    assert resp.startswith(b"HTTP/1.1 403")
    assert upstream.connections == 0


async def test_remote_client_loopback_any_port_is_refused(dns, upstream, remote_client):
    # Not only Frieren's ports: any loopback-only service on this machine.
    ac.reset_local_reserved_ports()
    proxy, port = await _start_proxy()
    try:
        resp = await _exchange(port, _get(f"http://127.0.0.1:{upstream.port}/", "x.test"))
    finally:
        await proxy.stop()
    assert resp.startswith(b"HTTP/1.1 403")
    assert upstream.connections == 0


async def test_remote_client_interface_address_on_frieren_port_is_refused(dns, upstream, remote_client):
    proxy, port = await _start_proxy()
    try:
        # The proxy's own listener port on this host's LAN address (a relay loop).
        resp = await _exchange(port, _get(f"http://lan-self.example.test:{port}/", "x.test"))
    finally:
        await proxy.stop()
    assert resp.startswith(b"HTTP/1.1 403")


async def test_remote_websocket_handshake_to_local_is_refused(dns, upstream, remote_client):
    proxy, port = await _start_proxy()
    try:
        resp = await _exchange(port, (
            f"GET http://127.0.0.1:{upstream.port}/ws HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{upstream.port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ).encode())
    finally:
        await proxy.stop()
    assert resp.startswith(b"HTTP/1.1 403")
    assert upstream.connections == 0


@pytest.mark.parametrize("bypassed", [False, True])
async def test_remote_connect_to_local_is_refused(dns, upstream, remote_client, bypassed):
    proxy, port = await _start_proxy(settings=_BypassAll() if bypassed else None)
    try:
        resp = await _exchange(port, f"CONNECT 127.0.0.1:{upstream.port} HTTP/1.1\r\n\r\n".encode())
    finally:
        await proxy.stop()
    assert resp.startswith(b"HTTP/1.1 403")
    assert upstream.connections == 0


async def test_every_request_on_a_kept_alive_tunnel_is_checked(dns, upstream, remote_client, public_backend):
    proxy, port = await _start_proxy()
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(b"CONNECT target.example.test:80 HTTP/1.1\r\n\r\n")
        await writer.drain()
        assert (await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)).startswith(b"HTTP/1.1 200")
        # Cleartext inside the tunnel (how ws:// is tunnelled): first request is fine.
        writer.write(b"GET /ok HTTP/1.1\r\nHost: target.example.test\r\n\r\n")
        await writer.drain()
        first = await _read_response(reader)
        # Second request on the same connection smuggles a userinfo-style authority.
        writer.write(f"GET @127.0.0.1:{upstream.port}/api/entries HTTP/1.1\r\n"
                     f"Host: 127.0.0.1:{upstream.port}\r\n\r\n".encode())
        await writer.drain()
        second = await _read_response(reader)
    finally:
        writer.close()
        await proxy.stop()
    assert first.startswith(b"HTTP/1.1 200") and first.endswith(b"public")
    assert second.startswith(b"HTTP/1.1 403")
    assert upstream.connections == 0


# ── DNS failure, timeout and rebinding ───────────────────────────────────────

async def test_resolution_failure_is_refused_not_forwarded(dns, upstream, remote_client):
    # First lookup fails, a second one would answer loopback: must not forward.
    dns.answers["flaky.example.test"] = [None, "127.0.0.1"]
    proxy, port = await _start_proxy()
    try:
        resp = await _exchange(port, _get(f"http://flaky.example.test:{upstream.port}/api/entries",
                                          "flaky.example.test"))
    finally:
        await proxy.stop()
    assert resp.startswith(b"HTTP/1.1 403")
    assert upstream.connections == 0


async def test_resolution_timeout_is_refused(dns, upstream, remote_client, monkeypatch):
    monkeypatch.setattr(ac, "_RELAY_RESOLVE_TIMEOUT_S", 0.05)
    dns.blocking["slow.example.test"] = threading.Event()
    proxy, port = await _start_proxy()
    try:
        resp = await _exchange(port, _get(f"http://slow.example.test:{upstream.port}/", "x.test"))
    finally:
        dns.blocking["slow.example.test"].set()
        await proxy.stop()
    assert resp.startswith(b"HTTP/1.1 403")
    assert upstream.connections == 0


async def test_rebinding_between_check_and_connect_is_refused(dns, upstream, remote_client):
    # The proxy's check sees a public address; httpx's own lookup then gets loopback.
    dns.answers["rebind.example.test"] = [_PUBLIC_IP, "127.0.0.1"]
    proxy, port = await _start_proxy()
    try:
        resp = await _exchange(port, _get(f"http://rebind.example.test:{upstream.port}/api/entries",
                                          f"127.0.0.1:{upstream.port}"))
    finally:
        await proxy.stop()
    assert resp.startswith(b"HTTP/1.1 502")
    assert upstream.received == b""   # the connect was refused before any byte was sent


async def test_rebinding_on_bypass_tunnel_is_refused(dns, upstream, remote_client):
    dns.answers["rebind.example.test"] = [_PUBLIC_IP, "127.0.0.1"]
    proxy, port = await _start_proxy(settings=_BypassAll())
    try:
        resp = await _exchange(
            port, f"CONNECT rebind.example.test:{upstream.port} HTTP/1.1\r\n\r\n".encode()
            + f"GET /api/entries HTTP/1.1\r\nHost: 127.0.0.1:{upstream.port}\r\n\r\n".encode())
    finally:
        await proxy.stop()
    assert resp.startswith(b"HTTP/1.1 403")
    assert upstream.received == b""


async def test_rebinding_on_websocket_relay_is_refused(dns, upstream, remote_client):
    dns.answers["rebind.example.test"] = [_PUBLIC_IP, "127.0.0.1"]
    proxy, port = await _start_proxy()
    try:
        resp = await _exchange(port, (
            f"GET http://rebind.example.test:{upstream.port}/ws HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{upstream.port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ).encode())
    finally:
        await proxy.stop()
    assert resp.startswith(b"HTTP/1.1 403")
    assert upstream.received == b""


# ── unaffected traffic ───────────────────────────────────────────────────────

async def test_loopback_client_to_local_url_is_still_forwarded(dns, upstream):
    proxy, port = await _start_proxy()
    try:
        resp = await _exchange(port, _get(f"http://127.0.0.1:{upstream.port}/api/entries",
                                          f"127.0.0.1:{upstream.port}"))
    finally:
        await proxy.stop()
    assert resp.startswith(b"HTTP/1.1 200") and resp.endswith(b"dashboard")
    assert b"GET /api/entries" in upstream.received


async def test_remote_client_to_public_target_is_still_forwarded(dns, upstream, remote_client, public_backend):
    proxy, port = await _start_proxy()
    try:
        # A spoofed loopback Host header does not change the decision either way.
        resp = await _exchange(port, _get("http://target.example.test/page", "127.0.0.1"))
    finally:
        await proxy.stop()
    assert resp.startswith(b"HTTP/1.1 200") and resp.endswith(b"public")
    assert public_backend.connects == [("target.example.test", 80)]
    assert b"GET /page" in b"".join(public_backend.writes)


# ── helpers ──────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("peer, expected", [
    (("127.0.0.1", 5000), True),
    (("127.8.9.10", 5000), True),
    (("::1", 5000, 0, 0), True),
    (("::ffff:127.0.0.1", 5000, 0, 0), True),
    (("192.0.2.7", 5000), False),
    (("fe80::1%en0", 5000, 0, 1), False),
    (None, False),
    ((), False),
])
def test_is_loopback_peer(peer, expected):
    assert _is_loopback_peer(peer) is expected


@pytest.mark.parametrize("host, port, expected", [
    ("127.0.0.1", 3000, "local"),
    ("0.0.0.0", 80, "local"),
    ("[::]", 80, "local"),
    ("[::ffff:127.0.0.1]", 80, "local"),
    ("2130706433", 80, "local"),
    ("app.localhost", 80, "local"),
    ("LOCALHOST.", 80, "local"),
    ("", 80, "local"),
    ("selfie.example.test", 80, "local"),
    (_INTERFACE_IP, 8088, "local"),
    ("lan-self.example.test", 8088, "local"),
    (_INTERFACE_IP, 3000, None),           # own LAN address, not a Frieren port
    ("target.example.test", 8088, None),
    (_PUBLIC_IP, 443, None),
    ("nx.example.test", 80, "unresolved"),
])
async def test_relay_destination_verdict(dns, host, port, expected):
    ac.register_local_reserved_ports(8088)
    assert await ac.relay_destination_verdict(host, port) == expected


async def test_guard_backend_refuses_and_closes_local_connection():
    closed = []

    class _Stream(_FakeStream):
        async def aclose(self):
            closed.append(True)

    class _Inner(_FakeBackend):
        async def connect_tcp(self, host, port, **kwargs):
            return _Stream("127.0.0.1", port, self.writes)

    inner = _Inner("127.0.0.1")
    with pytest.raises(OSError):
        await _RelayGuardBackend(inner, ()).connect_tcp("rebind.example.test", 8088)
    assert closed == [True] and inner.writes == []


def test_guarded_transport_installs_the_connect_check():
    # Fails loudly if an httpx/httpcore upgrade moves the pool's backend.
    proxy = ProxyServer(SessionStore(), ca=None, port=0)
    transport = proxy._guarded_transport()
    assert isinstance(transport._pool._network_backend, _RelayGuardBackend)
