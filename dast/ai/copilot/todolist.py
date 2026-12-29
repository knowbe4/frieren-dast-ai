"""Mission todolist — prerequisite-ordered plan for autonomous runs (5-C-2).

The ARTEX insight the driver was missing: a todolist where later items have
PREREQUISITES turns "keep going until complete" into an ordered plan the loop
can reason about — you cannot escalate candidates before endpoints are
scanned, and you cannot compose chains before candidates are escalated. The
todolist gives the autonomous prompt a stable backbone (rendered every turn),
gives the deterministic driver hooks to mark real completions (scans ran,
escalations done, chains inventoried), and gives the stuck detector another
honest signal: a run whose todolist has not moved in N turns is not making
progress.

In-memory by design — it lives on the session dict like every other piece of
run state (the durable stores remain app_knowledge / coverage ledger /
login_journal under ~/.dast-ai).
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import parse_qsl, unquote

_STATUSES = ("pending", "in_progress", "done", "failed")
_HYPOTHESIS_STATUSES = ("untested", "tested", "confirmed")
_MAX_HYPOTHESES = 8

_CSRF_TOKEN_KEY_RE = re.compile(
    r"(?:csrf|xsrf|__requestverificationtoken|authenticity_token|__viewstate|composetoken|form_token)",
    re.IGNORECASE,
)
_PRIV_OR_STATE_KEY_RE = re.compile(
    r"^(?:is_admin|admin|role|roles|plan|tier|status|state|approved|verified|"
    r"email_verified|balance|credits|quota|permissions|privilege|account_type)$",
    re.IGNORECASE,
)
_AUTHZ_SURFACE_RE = re.compile(
    r"/(?:admin|manage|users?|accounts?|orgs?|tenants?|billing|invoices?|orders?|projects?|settings|roles?|members?)(?:/|$)",
    re.IGNORECASE,
)
_DOUBLE_ENCODED_BODY_RE = re.compile(r"%3[dD]")


@dataclass
class BusinessHypothesis:
    """Structured human-pentester business/authz/workflow hypothesis tracked across turns."""

    id: str
    category: str          # multi_session_authz | form_workflow | mass_assignment
    endpoint: str          # e.g. "POST /api/account-prefs"
    hypothesis: str
    recommended_tool: str  # authz_differential_probe | form_replay | send_request
    entry_id: Optional[str] = None
    status: str = "untested"

    def to_dict(self) -> dict:
        out = {
            "id": self.id,
            "category": self.category,
            "endpoint": self.endpoint,
            "hypothesis": self.hypothesis,
            "recommended_tool": self.recommended_tool,
            "status": self.status,
        }
        if self.entry_id:
            out["entry_id"] = self.entry_id
        return out


@dataclass
class TodoItem:
    id: str
    title: str
    detail: str = ""
    prerequisites: List[str] = field(default_factory=list)
    status: str = "pending"
    updated_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {"id": self.id, "title": self.title, "detail": self.detail,
                "prerequisites": list(self.prerequisites), "status": self.status,
                "updated_at": self.updated_at}


class MissionTodoList:
    """Ordered mission items with prerequisites and honest status tracking."""

    def __init__(self) -> None:
        self._items: Dict[str, TodoItem] = {}
        self._hypotheses: Dict[str, BusinessHypothesis] = {}
        self.revision: int = 0  # bumped on every status change (stuck-detection input)

    @classmethod
    def seed_default(cls, objective: str = "") -> "MissionTodoList":
        """The canonical autonomous mission phases (ARTEX todolist shape)."""
        todo = cls()
        todo.add("map", "Map the target surface (crawl / explore / OpenAPI)")
        todo.add("auth", "Establish sessions for every login profile in play")
        todo.add("scan", "Scan the mapped endpoints (scan_surface / run_scan / sweeps)",
                 prerequisites=["map"])
        todo.add("escalate", "Escalate unconfirmed candidates with attack subagents",
                 prerequisites=["scan"])
        todo.add("chains", "Compose and validate attack chains from confirmed findings",
                 prerequisites=["escalate"])
        todo.add("wrapup", "Wrap up: findings recorded, coverage ledger honest",
                 prerequisites=["chains"])
        return todo

    @classmethod
    def from_dict(cls, items: List[dict]) -> "MissionTodoList":
        """Rebuild a todolist from ``to_dict()`` output (session resume 6-A-1).
        Preserves ids, statuses, prerequisites, details and ordering; the
        revision counter restarts at the item count (history is not durable)."""
        todo = cls()
        for raw in items or []:
            if not isinstance(raw, dict):
                continue
            item_id = str(raw.get("id", "")).strip()
            if not item_id:
                continue
            todo.add(
                item_id,
                str(raw.get("title", item_id)),
                detail=str(raw.get("detail", "")),
                prerequisites=[str(p) for p in (raw.get("prerequisites") or [])],
            )
            status = str(raw.get("status", "pending"))
            if status in _STATUSES:
                item = todo._items[item_id]
                item.status = status  # direct set — mark() would gate on prereqs
        todo.revision = len(todo._items)
        return todo

    # ── mutations ────────────────────────────────────────────────────────
    def add(self, id: str, title: str, detail: str = "",
            prerequisites: Optional[List[str]] = None) -> TodoItem:
        item = TodoItem(id=id, title=title, detail=detail,
                        prerequisites=list(prerequisites or []))
        self._items[id] = item
        self.revision += 1
        return item

    def mark(self, id: str, status: str, detail: str = "") -> bool:
        """Update an item's status. ``done`` requires all prerequisites done —
        a later item cannot honestly complete before its rungs."""
        if status not in _STATUSES:
            return False
        item = self._items.get(id)
        if item is None:
            return False
        if status == "done" and not self._prereqs_done(item):
            return False
        item.status = status
        if detail:
            item.detail = detail[:300]
        item.updated_at = time.time()
        self.revision += 1
        return True

    def _prereqs_done(self, item: TodoItem) -> bool:
        return all((self._items.get(p).status == "done")
                   for p in item.prerequisites if p in self._items)

    # ── queries ──────────────────────────────────────────────────────────
    def get(self, id: str) -> Optional[TodoItem]:
        return self._items.get(id)

    def next_actionable(self) -> List[TodoItem]:
        """Pending items whose prerequisites are all done — what the mission
        can legally start NOW (in seed order)."""
        return [item for item in self._items.values()
                if item.status == "pending" and self._prereqs_done(item)]

    def progress(self) -> dict:
        total = len(self._items)
        done = sum(1 for i in self._items.values() if i.status == "done")
        failed = sum(1 for i in self._items.values() if i.status == "failed")
        return {"done": done, "total": total, "failed": failed,
                "revision": self.revision}

    def to_dict(self) -> List[dict]:
        return [item.to_dict() for item in self._items.values()]

    # ── structured business hypotheses ───────────────────────────────────
    def add_hypothesis(self, hyp: BusinessHypothesis) -> BusinessHypothesis:
        existing = self._hypotheses.get(hyp.id)
        if existing is not None:
            if hyp.status in _HYPOTHESIS_STATUSES and existing.status != hyp.status:
                # Never downgrade a confirmed hypothesis back to untested.
                rank = {"untested": 0, "tested": 1, "confirmed": 2}
                if rank.get(hyp.status, 0) > rank.get(existing.status, 0):
                    existing.status = hyp.status
                    self.revision += 1
            return existing
        if len(self._hypotheses) < _MAX_HYPOTHESES:
            self._hypotheses[hyp.id] = hyp
            self.revision += 1
        return hyp

    def mark_hypothesis(self, hyp_id: str, status: str) -> bool:
        if status not in _HYPOTHESIS_STATUSES:
            return False
        hyp = self._hypotheses.get(hyp_id)
        if hyp is None:
            return False
        if hyp.status != status:
            hyp.status = status
            self.revision += 1
        return True

    def hypotheses(self) -> List[BusinessHypothesis]:
        return list(self._hypotheses.values())

    def untested_hypotheses(self) -> List[BusinessHypothesis]:
        return [h for h in self._hypotheses.values() if h.status == "untested"]

    def sync_hypotheses(self, store: Any, hosts: Sequence[str] = ()) -> List[BusinessHypothesis]:
        """Populate and update structured business/authz hypotheses from captured traffic."""
        for hyp in derive_business_hypotheses(store, hosts):
            self.add_hypothesis(hyp)
        return self.hypotheses()

    # ── prompt rendering ─────────────────────────────────────────────────
    _GLYPH = {"pending": "○", "in_progress": "◐", "done": "●", "failed": "✗"}
    _HYP_GLYPH = {"untested": "○", "tested": "●", "confirmed": "★"}

    def render(self, max_items: int = 12) -> str:
        if not self._items and not self._hypotheses:
            return ""
        lines: List[str] = []
        if self._items:
            prog = self.progress()
            lines.append(f"Mission todolist ({prog['done']}/{prog['total']} done):")
            for item in list(self._items.values())[:max_items]:
                glyph = self._GLYPH.get(item.status, "○")
                line = f"  {glyph} {item.title}"
                if item.detail:
                    line += f" — {item.detail}"
                if item.prerequisites:
                    line += f"  [after: {', '.join(item.prerequisites)}]"
                lines.append(line)
            nxt = self.next_actionable()
            if nxt:
                lines.append(f"Do NEXT: {nxt[0].title}")
        if self._hypotheses:
            hyps = list(self._hypotheses.values())[:_MAX_HYPOTHESES]
            done_h = sum(1 for h in hyps if h.status in ("tested", "confirmed"))
            lines.append(f"Business & authz hypotheses ({done_h}/{len(hyps)} tested):")
            for h in hyps:
                glyph = self._HYP_GLYPH.get(h.status, "○")
                eid_hint = f", entry_id={h.entry_id}" if h.entry_id else ""
                lines.append(
                    f"  {glyph} [{h.category}] {h.endpoint} -> {h.hypothesis} "
                    f"(tool: {h.recommended_tool}{eid_hint})"
                )
        return "\n".join(lines)


def _host_filter(hosts: Sequence[str]) -> set:
    return {str(h).split(":")[0].lower() for h in (hosts or []) if h}


def _extract_unrequested_priv_fields(req_body: bytes, resp_body: bytes) -> List[str]:
    try:
        req_obj = json.loads(req_body.decode("utf-8", errors="replace")) if req_body else {}
        resp_obj = json.loads(resp_body.decode("utf-8", errors="replace")) if resp_body else {}
    except Exception:
        return []
    if not isinstance(req_obj, dict) or not isinstance(resp_obj, dict):
        return []
    req_keys = {str(k).lower() for k in req_obj}
    candidates: List[str] = []
    containers = [resp_obj]
    for wrapper in ("data", "user", "account", "profile", "result", "settings", "preferences"):
        sub = resp_obj.get(wrapper)
        if isinstance(sub, dict):
            containers.append(sub)
    for obj in containers:
        for k in obj:
            ks = str(k)
            if ks.lower() not in req_keys and _PRIV_OR_STATE_KEY_RE.match(ks) and ks not in candidates:
                candidates.append(ks)
    return candidates[:4]


def derive_business_hypotheses(
    store: Any,
    hosts: Sequence[str] = (),
) -> List[BusinessHypothesis]:
    """Deterministically synthesize human-pentester business, workflow & multi-session
    authorization hypotheses from captured proxy entries (zero LLM calls, fail-open)."""
    if store is None or not hasattr(store, "in_scope_entries"):
        return []
    try:
        entries = list(store.in_scope_entries() or [])
    except Exception:
        return []
    if not entries:
        return []

    focus = _host_filter(hosts)
    named_sessions = []
    if hasattr(store, "get_named_sessions"):
        try:
            named_sessions = list(store.get_named_sessions() or [])
        except Exception:
            named_sessions = []

    session_pair_label = ""
    if len(named_sessions) >= 2:
        names = [f"{s.name}({getattr(s, 'role', '') or 'user'})" for s in named_sessions[:2]]
        session_pair_label = f"{names[0]} vs {names[1]}"

    out: List[BusinessHypothesis] = []
    seen_ids: set = set()

    for entry in reversed(entries):
        if len(out) >= _MAX_HYPOTHESES:
            break
        source = getattr(entry, "source", "proxy")
        if source in ("agent", "scanner", "out-of-scope", "imported"):
            continue
        host = (getattr(entry, "host", "") or "").split(":")[0].lower()
        if focus and host and host not in focus:
            continue
        method = (getattr(entry, "method", "GET") or "GET").upper()
        raw_path = (getattr(entry, "path", "/") or "/").split("?", 1)[0]
        endpoint_label = f"{method} {raw_path}"
        has_confirmed_finding = any(
            isinstance(f, dict) and f.get("confirmed")
            for f in (getattr(entry, "findings", None) or [])
        )
        was_scanned = bool(getattr(entry, "scan_result", None))
        hyp_status = "confirmed" if has_confirmed_finding else ("tested" if was_scanned else "untested")

        req_body: bytes = getattr(entry, "request_body", None) or b""
        resp_body: bytes = getattr(entry, "response_body", None) or b""
        ct = (getattr(entry, "content_type", "") or "").lower()
        req_ct = ""
        for hk, hv in (getattr(entry, "request_headers", None) or {}).items():
            if str(hk).lower() == "content-type":
                req_ct = str(hv).lower()
                break

        # 1. Multi-session A-vs-B authorization hypothesis (BOLA / BFLA)
        if session_pair_label and (_AUTHZ_SURFACE_RE.search(raw_path) or method in ("POST", "PUT", "PATCH", "DELETE")):
            hid = f"hyp-authz:{method}:{raw_path}"
            if hid not in seen_ids:
                seen_ids.add(hid)
                out.append(BusinessHypothesis(
                    id=hid,
                    category="multi_session_authz",
                    endpoint=endpoint_label,
                    hypothesis=(
                        f"Compare {session_pair_label} access on {raw_path} "
                        "to verify tenant/object isolation (BOLA) and role enforcement (BFLA)"
                    ),
                    recommended_tool="authz_differential_probe",
                    entry_id=getattr(entry, "id", None),
                    status=hyp_status,
                ))
                if len(out) >= _MAX_HYPOTHESES:
                    break

        # 2. Stateful form / double-encoded / multipart upload workflow hypothesis
        if method in ("POST", "PUT", "PATCH") and req_body:
            body_preview = req_body[:8192].decode("utf-8", errors="replace")
            is_double_enc = "=" not in body_preview and bool(_DOUBLE_ENCODED_BODY_RE.search(body_preview))
            decoded_view = unquote(body_preview) if is_double_enc else body_preview
            form_keys = [k for k, _ in parse_qsl(decoded_view, keep_blank_values=True)]
            has_csrf = any(_CSRF_TOKEN_KEY_RE.search(k) for k in form_keys)
            is_multipart = "multipart/form-data" in req_ct
            has_upload_ref = any("tmpname" in k.lower() or "upload" in k.lower() or "file" in k.lower() for k in form_keys)
            if is_double_enc or has_csrf or is_multipart or has_upload_ref:
                hid = f"hyp-form:{method}:{raw_path}"
                if hid not in seen_ids:
                    seen_ids.add(hid)
                    traits = []
                    if is_double_enc:
                        traits.append("double-URL-encoded")
                    if has_csrf:
                        traits.append("CSRF-protected")
                    if is_multipart or has_upload_ref:
                        traits.append("file-upload")
                    trait_str = "+".join(traits) or "stateful"
                    out.append(BusinessHypothesis(
                        id=hid,
                        category="form_workflow",
                        endpoint=endpoint_label,
                        hypothesis=(
                            f"Replay {trait_str} form submission mutating file/path/role parameters "
                            "with fresh CSRF & upload state"
                        ),
                        recommended_tool="form_replay",
                        entry_id=getattr(entry, "id", None),
                        status=hyp_status,
                    ))
                    if len(out) >= _MAX_HYPOTHESES:
                        break

        # 3. Mass assignment / privilege state-transition hypothesis with Read-After-Write
        if method in ("POST", "PUT", "PATCH") and ("json" in ct or "json" in req_ct):
            extra_priv = _extract_unrequested_priv_fields(req_body, resp_body[:32768])
            if extra_priv:
                hid = f"hyp-mass:{method}:{raw_path}"
                if hid not in seen_ids:
                    seen_ids.add(hid)
                    fields_csv = ", ".join(extra_priv)
                    out.append(BusinessHypothesis(
                        id=hid,
                        category="mass_assignment",
                        endpoint=endpoint_label,
                        hypothesis=(
                            f"Response exposes unrequested privilege/state field(s) [{fields_csv}]; "
                            "inject modified values and re-GET to prove Read-After-Write persistence"
                        ),
                        recommended_tool="send_request",
                        entry_id=getattr(entry, "id", None),
                        status=hyp_status,
                    ))

    return out
