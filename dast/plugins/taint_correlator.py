"""
Taint Correlator plugin — passively watches every proxied response for taint
markers that agents (and the taint seeder) inject at entry points, and records
where each marker surfaces.

The signal that matters is *cross-endpoint* surfacing: a unique benign marker
injected at endpoint A appearing in the response of endpoint B proves that user
input persisted and flowed across a request boundary. That is the exact surface
of stored XSS, second-order SQL injection, and cross-endpoint reflection — vulns
that reflection-only detection on the injecting request cannot see.

This plugin does not send traffic; it only observes. Immediate same-endpoint
reflection is intentionally ignored here (the reflected-XSS agents own that case)
to keep noise low. Correlations are recorded once per (marker, sink endpoint) so
each data flow is reported exactly once.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from dast.proxy.plugin_base import ProxyPlugin
from dast.utils.logger import get_logger

if TYPE_CHECKING:
    from dast.proxy.session_store import ProxyEntry, SessionStore

logger = get_logger(__name__)


_SECOND_ORDER_CLASSES = ("xss", "ssti", "sqli")


def _schedule_second_order_probe(store: "SessionStore", taint_store, marker, sink_url: str) -> bool:
    """Queue a one-time targeted second-order verification on the taint source entry."""
    if not hasattr(taint_store, "claim_second_order_probe"):
        return False
    if not (
        hasattr(store, "_best_entry_for_url")
        and hasattr(store, "get_entry")
        and hasattr(store, "enqueue_for_scan")
    ):
        return False

    src_id = store._best_entry_for_url(marker.source_url, marker.source_method)
    if not src_id:
        return False
    src_entry = store.get_entry(src_id)
    if src_entry is None:
        return False

    # Respect "AI Disabled By Default": only schedule active agent follow-ups when
    # agents are already enabled for this session or this specific entry.
    agents_allowed = bool(
        getattr(store, "ai_mode", False)
        or getattr(src_entry, "ai_queued", False)
        or getattr(src_entry, "source", "") == "imported"
    )
    if not agents_allowed:
        return False

    if not taint_store.claim_second_order_probe(marker.source_url, marker.source_param, sink_url):
        return False

    if getattr(src_entry, "scan_result", None):
        existing_only = list(getattr(src_entry, "only_attack_types", None) or [])
        merged = list(dict.fromkeys([*existing_only, *_SECOND_ORDER_CLASSES]))
        src_entry.only_attack_types = merged
        src_entry.skip_dedup = True
        src_entry.queued_for_scan = True
        store.enqueue_for_scan(src_entry.id)
    else:
        existing_focus = list(getattr(src_entry, "focus_attack_types", None) or [])
        src_entry.focus_attack_types = list(dict.fromkeys([*existing_focus, *_SECOND_ORDER_CLASSES]))
        if not getattr(src_entry, "queued_for_scan", False):
            src_entry.queued_for_scan = True
            store.enqueue_for_scan(src_entry.id)

    logger.info(
        "Taint correlator: scheduled second-order verification on source endpoint",
        source_entry_id=src_entry.id,
        source_url=marker.source_url,
        source_param=marker.source_param,
        sink_url=sink_url,
        classes=list(_SECOND_ORDER_CLASSES),
    )
    return True


class TaintCorrelatorPlugin(ProxyPlugin):
    name        = "taint-correlator"
    description = "Correlates injected taint markers with the responses they surface in (stored/second-order flows)"
    version     = "1.0.0"
    author      = "Frieren DAST-AI"
    enabled     = True

    async def on_entry(self, entry: "ProxyEntry", store: "SessionStore") -> None:
        taint_store = getattr(store, "taint_store", None)
        if taint_store is None or not entry.response_body:
            return

        try:
            body = entry.response_body.decode("utf-8", errors="replace")
        except Exception as exc:
            logger.warning("Taint correlator: response decode failed", url=entry.url, error=str(exc))
            return

        hits = taint_store.find_hits(entry.url, body, observed_entry_id=entry.id)
        for hit in hits:
            # Same-endpoint reflection is normal request echo — the reflected-XSS
            # agents cover it. Only cross-endpoint surfacing is a stored/second-order
            # signal worth a finding.
            if not hit.is_cross_location:
                continue
            if not taint_store.record_correlation(hit):
                continue  # already reported this data flow

            marker = hit.marker
            store.add_finding(
                entry.id,
                {
                    "title": "Cross-Endpoint Input Reflection (Stored / Second-Order Injection Surface)",
                    "severity": "low",
                    "cwe": "CWE-79",
                    "attack_type": "taint",
                    "evidence": (
                        f"A unique marker injected into parameter {marker.source_param!r} "
                        f"({marker.source_location}) of {marker.source_method} {marker.source_url} "
                        f"surfaced in the response of {entry.method} {entry.url}. "
                        f"Input persisted and crossed a request boundary — confirm the sink "
                        f"context for stored XSS / second-order injection."
                    ),
                    "parameter": marker.source_param,
                    # A lead, not a vulnerability: showing persisted input on
                    # another page is often by design (a profile name on the
                    # profile page), and an alphanumeric marker cannot show
                    # whether the sink escapes it. Held for review.
                    "confirmed": False,
                    "needs_review": True,
                    "validated_by": ["taint-correlation"],
                },
                "vulnerable",
            )
            logger.info(
                "Taint correlator: cross-endpoint data flow flagged",
                source_url=marker.source_url,
                source_param=marker.source_param,
                sink_url=entry.url,
            )
            _schedule_second_order_probe(store, taint_store, marker, entry.url)
