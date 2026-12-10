"""WebSocket injection agent — deterministic injection into JSON message fields.

Runs on a WebSocket handshake entry (the ``websocket-observer``
plugin tags 101 entries with ``focus_attack_types=["cswsh", "ws_injection"]``)
and uses the messages the proxy relay CAPTURED for that endpoint: every client
text message that is JSON (or a socket.io-style ``42[...]`` packet whose body is
JSON) becomes a template. For each template the agent:

  1. replays the template unmodified (plus the client messages captured before
     it, the protocol's setup exchange) to get a BASELINE of server answers;
  2. for each string/number leaf field (auth-token-looking keys skipped), replays
     the template with that field replaced by a payload from the existing
     payload sets — ``sqli/error_based`` and ``xss/basic`` — on a fresh socket;
  3. applies two oracles to the answers:
       * SQL error signature (the SQLi agent's ``error_signatures``) present in
         the probe answers but NOT in the baseline — with the payload's own echo
         removed first. When the baseline already errors, the quote-escaped twin
         must repair it (same differential control as the HTTP SQLi agent).
         Confirmed, deterministic.
       * the exact XSS payload reflected unencoded in an answer and absent from
         the baseline. A WS echo alone does not prove script execution (that
         depends on how the client renders it), so this is UNCONFIRMED and goes
         to the red-team validator.

Safety: detection-only payloads, every replay is scope-gated / self-target /
dead-host checked inside ``ws_replay.replay_messages`` before connecting, a hard
probe budget per endpoint, and a short delay between sockets. Agent probes are
NOT recorded in the capture store so they can never evict the operator's
captured traffic; the probe and answers are carried in the finding instead.
"""

from __future__ import annotations

import asyncio
import copy
import json
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, List, Optional, Tuple

from dast.ai.agent_base import AgentFinding, VulnAgent
from dast.agents.sqli_agent import _build_error_re
from dast.payloads.loader import get_payloads
from dast.proxy.plugin_manager import log_event
from dast.proxy.ws_capture import get_active_capture, get_active_settings
from dast.proxy.ws_replay import preamble_for, replay_messages
from dast.utils.logger import get_logger

if TYPE_CHECKING:
    from dast.proxy.ws_capture import WebSocketCaptureStore, WsConnection, WsMessage
    from dast.scanners.active_checks import CheckTarget
    from dast.scanners.collaborator import CollaboratorService

logger = get_logger(__name__)

_MAX_TEMPLATES = 3
_MAX_FIELDS_PER_TEMPLATE = 6
_SQLI_PAYLOADS = 3
_XSS_PAYLOADS = 2
_MAX_PROBES = 60
_PROBE_DELAY_S = 0.1
_REPLAY_TIMEOUT_S = 5.0
_REPLAY_IDLE_S = 0.5
_EVIDENCE_CHARS = 1500

# Mutating a session token only breaks the socket's auth — no injection value.
_SKIP_KEY_RE = re.compile(r"token|csrf|xsrf|jwt|auth|session|signature|secret|password|nonce",
                          re.IGNORECASE)
# socket.io / engine.io packet: numeric type prefix followed by a JSON body.
_PREFIXED_JSON_RE = re.compile(r"^(\d{1,3})([\[{].*)$", re.DOTALL)
# Traffic sources that represent the operator's real browsing (not our replays).
_CAPTURE_SOURCES = ("proxy", "browse", "crawler")

PathT = Tuple[Any, ...]


@dataclass
class _Template:
    message: "WsMessage"
    prefix: str
    body: Any               # parsed JSON body
    preamble: List[str]

    def render(self, body: Any) -> str:
        return self.prefix + json.dumps(body, separators=(",", ":"), ensure_ascii=False)


def parse_json_message(text: str) -> Optional[Tuple[str, Any]]:
    """Return (prefix, parsed body) for a JSON / prefixed-JSON message, else None.
    Only objects and arrays count — a bare JSON string or number has no fields."""
    stripped = text.strip()
    prefix = ""
    match = _PREFIXED_JSON_RE.match(stripped)
    if match and not stripped.startswith(("[", "{")):
        prefix, stripped = match.group(1), match.group(2)
    if not stripped.startswith(("[", "{")):
        return None
    try:
        body = json.loads(stripped)
    except ValueError:
        return None
    if not isinstance(body, (dict, list)):
        return None
    return prefix, body


def injectable_paths(body: Any, prefixed: bool = False,
                     limit: int = _MAX_FIELDS_PER_TEMPLATE) -> List[PathT]:
    """Leaf paths whose value is a string or number. For a prefixed (socket.io)
    array the first element is the event NAME, not data — it is skipped."""
    paths: List[PathT] = []

    def walk(node: Any, path: PathT) -> None:
        if len(paths) >= limit:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                if _SKIP_KEY_RE.search(str(key)):
                    continue
                walk(value, path + (key,))
        elif isinstance(node, list):
            for index, value in enumerate(node):
                if prefixed and not path and index == 0 and isinstance(value, str):
                    continue
                walk(value, path + (index,))
        elif isinstance(node, (str, int, float)) and not isinstance(node, bool):
            paths.append(path)

    walk(body, ())
    return paths


def set_path(body: Any, path: PathT, value: Any) -> Any:
    clone = copy.deepcopy(body)
    node = clone
    for step in path[:-1]:
        node = node[step]
    node[path[-1]] = value
    return clone


def get_path(body: Any, path: PathT) -> Any:
    node = body
    for step in path:
        node = node[step]
    return node


def path_label(path: PathT) -> str:
    label = ""
    for step in path:
        label += f"[{step}]" if isinstance(step, int) else (f".{step}" if label else str(step))
    return label or "(root)"


def _answers_text(result: Any) -> str:
    return "\n".join(result.response_texts())


def _strip_echo(text: str, payload: str) -> str:
    """Remove the payload's own echo (raw and JSON-escaped) before matching
    signatures, so a server that merely echoes input never matches itself."""
    escaped = json.dumps(payload)[1:-1]
    return text.replace(payload, "").replace(escaped, "")


def _is_websocket_target(target: "CheckTarget") -> bool:
    focus = {t.lower() for t in (getattr(target, "focus_attack_types", None) or [])}
    if focus & {"ws_injection", "websocket"}:
        return True
    if target.url.lower().startswith(("ws://", "wss://")):
        return True
    return any(k.lower() == "upgrade" and str(v).lower() == "websocket"
               for k, v in (target.headers or {}).items())


def _select_connection(capture: "WebSocketCaptureStore", url: str) -> Optional["WsConnection"]:
    for conn in capture.find_by_url(url):
        if conn.source not in _CAPTURE_SOURCES:
            continue
        if any(m.direction == "client" and m.opcode == "text" and parse_json_message(m.data)
               for m in conn.messages):
            return conn
    return None


def _templates(conn: "WsConnection") -> List[_Template]:
    templates: List[_Template] = []
    seen_shapes = set()
    for message in conn.messages:
        if message.direction != "client" or message.opcode != "text" or message.truncated:
            continue
        parsed = parse_json_message(message.data)
        if parsed is None:
            continue
        prefix, body = parsed
        shape = (prefix, tuple(path_label(p) for p in injectable_paths(body, bool(prefix), 50)))
        if not shape[1] or shape in seen_shapes:
            continue
        seen_shapes.add(shape)
        templates.append(_Template(message=message, prefix=prefix, body=body,
                                   preamble=preamble_for(conn, message.index)))
        if len(templates) >= _MAX_TEMPLATES:
            break
    return templates


class WsInjectionAgent(VulnAgent):
    name = "WebSocket Injection Agent"
    attack_type = "ws_injection"
    description = (
        "Deterministic injection into JSON fields of captured WebSocket messages: "
        "SQL error signatures and unencoded payload reflection vs a replayed baseline"
    )

    async def run(
        self,
        target: "CheckTarget",
        client=None,  # unused — WebSocket replays use their own sockets
        collaborator: Optional["CollaboratorService"] = None,
    ) -> List[AgentFinding]:
        if not _is_websocket_target(target):
            return []  # plain HTTP endpoints (incl. socket.io polling) are not WS targets
        capture = get_active_capture()
        if capture is None:
            return []
        conn = _select_connection(capture, target.url)
        if conn is None:
            logger.debug("ws_injection: no captured JSON messages", url=target.url)
            return []
        templates = _templates(conn)
        if not templates:
            return []

        self._settings = get_active_settings()
        self._conn = conn
        self._probes = 0
        self._error_re = _build_error_re()
        sqli_payloads = get_payloads("sqli", "error_based")[:_SQLI_PAYLOADS]
        xss_payloads = get_payloads("xss", "basic")[:_XSS_PAYLOADS]
        logger.info("ws_injection: start", url=conn.ws_url, templates=len(templates))

        findings: List[AgentFinding] = []
        for template in templates:
            baseline = await self._send(template, template.body)
            if baseline is None or not baseline.ok:
                logger.debug("ws_injection: baseline replay failed", url=conn.ws_url,
                             error=getattr(baseline, "error", "budget"))
                continue
            baseline_text = _answers_text(baseline)
            for path in injectable_paths(template.body, bool(template.prefix)):
                finding = await self._test_sqli(template, path, sqli_payloads, baseline_text)
                if finding is None:
                    finding = await self._test_reflection(template, path, xss_payloads,
                                                          baseline_text)
                if finding is not None:
                    findings.append(finding)
                if self._probes >= _MAX_PROBES:
                    logger.info("ws_injection: probe budget exhausted", url=conn.ws_url)
                    return findings
        logger.info("ws_injection: done", url=conn.ws_url, findings=len(findings),
                    probes=self._probes)
        return findings

    async def _send(self, template: _Template, body: Any):
        if self._probes >= _MAX_PROBES:
            return None
        if self._probes:
            await asyncio.sleep(_PROBE_DELAY_S)
        self._probes += 1
        self.probe_count += 1
        return await replay_messages(
            self._conn.url, self._conn.handshake_headers,
            [*template.preamble, template.render(body)],
            settings=self._settings, capture=None, source="agent",
            timeout=_REPLAY_TIMEOUT_S, idle_s=_REPLAY_IDLE_S,
        )

    def _inject(self, template: _Template, path: PathT, payload: str) -> Any:
        original = get_path(template.body, path)
        value = f"{original}{payload}" if isinstance(original, (int, float)) else payload
        return set_path(template.body, path, value)

    async def _test_sqli(self, template: _Template, path: PathT, payloads: List[str],
                         baseline_text: str) -> Optional[AgentFinding]:
        baseline_has_error = bool(self._error_re.search(baseline_text))
        for payload in payloads:
            body = self._inject(template, path, payload)
            result = await self._send(template, body)
            if result is None:
                return None
            if not result.ok:
                continue
            probe_text = _answers_text(result)
            match = self._error_re.search(_strip_echo(probe_text, payload))
            if not match:
                continue
            if baseline_has_error:
                # Differential control (same as the HTTP SQLi agent): the
                # quote-escaped twin must make the error go away.
                escaped = payload.replace("'", "''").replace('"', '""')
                if escaped == payload:
                    continue
                control = await self._send(template, self._inject(template, path, escaped))
                if control is None or not control.ok or self._error_re.search(
                        _strip_echo(_answers_text(control), escaped)):
                    continue
            snippet = probe_text[max(0, match.start() - 60):match.end() + 80]
            return self._finding(
                template, path, payload, result, baseline_text,
                title="SQL Injection via WebSocket Message (Error-Based)",
                severity="high", cwe="CWE-89", attack_type="sqli", confirmed=True,
                summary=f"SQL error signature {match.group(0)!r} appeared in the server's "
                        f"WebSocket answer only when the field was injected: {snippet!r}",
            )
        return None

    async def _test_reflection(self, template: _Template, path: PathT, payloads: List[str],
                               baseline_text: str) -> Optional[AgentFinding]:
        for payload in payloads:
            if payload in baseline_text:
                continue
            result = await self._send(template, self._inject(template, path, payload))
            if result is None:
                return None
            if not result.ok:
                continue
            if payload not in _answers_text(result):
                continue
            return self._finding(
                template, path, payload, result, baseline_text,
                title="HTML Payload Reflected Unencoded in WebSocket Message",
                severity="medium", cwe="CWE-79", attack_type="xss", confirmed=False,
                summary="The injected markup came back byte-for-byte in a server "
                        "WebSocket message. Exploitability depends on how the client "
                        "renders this message (innerHTML vs textContent) and whether it "
                        "is broadcast to other users.",
            )
        return None

    def _finding(self, template: _Template, path: PathT, payload: str, result: Any,
                 baseline_text: str, *, title: str, severity: str, cwe: str,
                 attack_type: str, confirmed: bool, summary: str) -> AgentFinding:
        conn = self._conn
        sent = "\n".join(f"-> {m}" for m in result.sent)
        answers = "\n".join(f"<- {r['data']}" for r in result.responses)
        handshake = "\n".join(f"{k}: {v}" for k, v in conn.handshake_headers.items())
        label = path_label(path)
        log_event("agent", "finding", f"{title} on {conn.ws_url} field {label}",
                  url=conn.url, finding=title, source="agent")
        return AgentFinding(
            title=title,
            severity=severity,
            cwe=cwe,
            attack_type=attack_type,
            evidence=(
                f"{summary}\n\nWebSocket {conn.ws_url}, JSON field '{label}' of the captured "
                f"client message #{template.message.index}.\n\nBaseline answers:\n"
                f"{baseline_text[:_EVIDENCE_CHARS] or '(none)'}\n\nProbe:\n{sent}\n\n"
                f"Probe answers:\n{answers[:_EVIDENCE_CHARS]}"
            ),
            payload=payload,
            parameter=f"ws:{label}",
            url=conn.url,
            request_method="WS",
            confirmed=confirmed,
            bypass_validation=confirmed,
            raw_response_snippet=answers[:500],
            raw_request=f"GET {conn.path} (WebSocket handshake)\n{handshake}"[:_EVIDENCE_CHARS],
            raw_response=baseline_text[:_EVIDENCE_CHARS],
            probe_request=sent[:_EVIDENCE_CHARS],
            probe_response=answers[:_EVIDENCE_CHARS],
        )


from dast.ai.coordinator import Coordinator  # noqa: E402

Coordinator.register(WsInjectionAgent)
