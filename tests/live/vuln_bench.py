"""
Live vulnerability-detection benchmark — measures the scanner's true-positive,
false-positive and false-negative rate against a hand-labelled ground-truth
spec, end to end through the running Frieren proxy + dashboard.

This answers the question unit tests and the LLM eval harness cannot: given a
real vulnerable app, does the full pipeline (proxy interception -> coordinator
-> agents -> LLM/deterministic validation -> dashboard) actually surface the
vulns that are really there, and only those? It is the empirical counterpart to
tests/evals/ (which scores individual LLM decisions in isolation).

Opt-in and NOT part of `uv run pytest`: it needs a running proxy, a configured
AI provider, and a live vulnerable target. See tests/live/README.md.

All traffic is driven THROUGH the proxy (never straight at the target and never
by invoking agents directly) so the run exercises the exact production path.

Usage:
    # Start the proxy first (separate terminal), then bring up the target:
    #   uv run dast-ai proxy
    #   docker run --rm -it -p 8081:80 vulnerables/web-dvwa
    uv run python -m tests.live.vuln_bench --spec tests/live/ground_truth/dvwa.yaml
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, urlsplit

import httpx
import yaml

from dast.utils.logger import get_logger

logger = get_logger(__name__)

_USER_TOKEN_RE = re.compile(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]", re.IGNORECASE)


@dataclass
class EndpointResult:
    path: str
    expected: Set[str]
    found: Set[str] = field(default_factory=set)
    # Proof regression gate. ``min_poe`` (spec, per endpoint) is the
    # PoE every TP here must reach; ``poe`` is the best level observed per class.
    min_poe: int = 0
    poe: Dict[str, int] = field(default_factory=dict)

    @property
    def true_positives(self) -> Set[str]:
        return self.expected & self.found

    @property
    def false_negatives(self) -> Set[str]:
        return self.expected - self.found

    @property
    def poe_shortfalls(self) -> Set[str]:
        return {a for a in self.true_positives if self.poe.get(a, 0) < self.min_poe}


@dataclass
class BenchReport:
    target: str
    endpoints: List[EndpointResult] = field(default_factory=list)
    false_positives: List[Tuple[str, str]] = field(default_factory=list)  # (path, attack_type)
    held_for_review: List[Tuple[str, str]] = field(default_factory=list)  # (path, attack_type)
    # Routes the passive pipeline must have discovered (spec
    # ``expect_discovered_routes``) that never showed up in the history.
    missing_routes: List[str] = field(default_factory=list)
    # Request-volume and agent-dispatch telemetry (excluded from outcome() equality so
    # noise-reduction stages preserve --same-as detection checks while measuring probe cuts).
    telemetry: Dict[str, object] = field(default_factory=dict)

    @property
    def total_tp(self) -> int:
        return sum(len(e.true_positives) for e in self.endpoints)

    @property
    def total_fn(self) -> int:
        return sum(len(e.false_negatives) for e in self.endpoints)

    @property
    def total_fp(self) -> int:
        return len(self.false_positives)

    @property
    def total_held_for_review(self) -> int:
        return len(self.held_for_review)

    @property
    def total_poe_shortfall(self) -> int:
        return sum(len(e.poe_shortfalls) for e in self.endpoints)

    @property
    def recall(self) -> float:
        expected = self.total_tp + self.total_fn
        return self.total_tp / expected if expected else 1.0

    @property
    def precision(self) -> float:
        reported = self.total_tp + self.total_fp
        return self.total_tp / reported if reported else 1.0


class ProxyBench:
    """Drives a ground-truth spec through a running proxy and scores findings."""

    def __init__(
        self,
        spec: dict,
        proxy_port: int,
        dashboard_port: int,
        scan_timeout: float,
        deterministic: bool = False,
    ):
        self.spec = spec
        self.proxy_url = f"http://127.0.0.1:{proxy_port}"
        self.dashboard = f"http://127.0.0.1:{dashboard_port}"
        self.scan_timeout = scan_timeout
        self.deterministic = deterministic
        self.base_url: str = spec["target"]["base_url"].rstrip("/")
        # Bearer token for authenticated endpoints, populated by _authenticate.
        self._auth_headers: Dict[str, str] = {}

    # ── dashboard control plane ──────────────────────────────────────────────

    def _configure_scope_and_mode(self) -> None:
        scope = self.spec.get("scope", {})
        rule = {
            "enabled": True,
            "protocol": "any",
            "host": str(scope.get("host", "")),
            "port": str(scope.get("port", "")),
            "file": "",
            "kind": "include",
        }
        resp = httpx.post(f"{self.dashboard}/api/settings/scope", json={"rule": rule}, timeout=10)
        resp.raise_for_status()
        # Keep ambient AI auto-scan OFF: POST /api/scan marks the entries
        # ai_queued, which already runs the full agent arsenal even with AI mode
        # off (see scan_worker run_agents). Ambient mode would also scan the
        # benchmark's own helper requests (login, review-id lookup, redirect
        # follows) — not ground-truth endpoints — adding minutes of queue time,
        # pushing the targeted scans past the drain timeout, and scoring
        # unrelated passive findings (e.g. the JWT in the auth header) as false
        # positives. The benchmark measures exactly the endpoints it drives.
        httpx.post(f"{self.dashboard}/api/mode", json={"ai_mode": False}, timeout=10).raise_for_status()
        # Also disable suggestion auto-scan so the queue holds ONLY the entries
        # we explicitly enqueue.
        httpx.post(f"{self.dashboard}/api/ai/auto-scan", json={"enabled": False}, timeout=10).raise_for_status()
        if self.deterministic:
            # Explicitly disable all scan-pipeline LLM toggles via the control
            # plane so `--deterministic` behaves identically even on hosts with
            # live provider credentials.
            httpx.post(
                f"{self.dashboard}/api/scan-config",
                json={
                    "llm_planner": False,
                    "llm_validator": False,
                    "passive_ai": False,
                    "discovery_llm_classify": False,
                },
                timeout=10,
            ).raise_for_status()
        if self.spec.get("scan_config"):  # options that are off by default
            httpx.post(f"{self.dashboard}/api/scan-config", json=self.spec["scan_config"],
                       timeout=10).raise_for_status()
        logger.info("Bench: scope configured, ambient auto-scan off",
                    host=rule["host"], port=rule["port"], deterministic=self.deterministic)

    # ── target driving (through the proxy) ───────────────────────────────────

    def _client(self) -> httpx.Client:
        # Route every request through the Frieren proxy so it is intercepted;
        # verify=False because the proxy MITMs TLS with its own CA.
        return httpx.Client(
            proxy=self.proxy_url,
            verify=False,
            timeout=15,
            follow_redirects=True,
        )

    def _authenticate(self, client: httpx.Client) -> None:
        auth = self.spec["target"].get("auth", {})
        if auth.get("type") == "dvwa":
            self._authenticate_dvwa(client, auth)
        elif auth.get("type") == "juiceshop":
            self._authenticate_juiceshop(client, auth)
        elif auth.get("type") in (None, "none"):
            logger.info("Bench: no authentication configured")
        else:
            raise ValueError(f"Unknown auth type: {auth.get('type')!r}")
        self._register_secondary_auth(client)

    def _juiceshop_token(self, client: httpx.Client, email: str, password: str) -> str:
        resp = client.post(f"{self.base_url}/rest/user/login",
                           json={"email": email, "password": password})
        resp.raise_for_status()
        return resp.json()["authentication"]["token"]

    def _register_secondary_auth(self, client: httpx.Client) -> None:
        """Multi-account. ``target.secondary_auth`` logs in a second
        account and registers BOTH identities as named sessions over HTTP
        (POST /api/named-sessions, no browser) so the cross-account agents
        (cross_session_idor, bfla, authz_ladder) have a second identity."""
        secondary = self.spec["target"].get("secondary_auth")
        if not secondary:
            return
        primary = self.spec["target"].get("auth", {})
        if secondary.get("type") != "juiceshop" or primary.get("type") != "juiceshop":
            raise ValueError("secondary_auth is implemented for juiceshop targets only")
        token_b = self._juiceshop_token(client, secondary["email"], secondary["password"])
        for name, role, headers in (
            (primary.get("name", "primary"), primary.get("role", "admin"), self._auth_headers),
            (secondary.get("name", "secondary"), secondary.get("role", "customer"),
             {"authorization": f"Bearer {token_b}"}),
        ):
            httpx.post(f"{self.dashboard}/api/named-sessions",
                       json={"name": name, "role": role, "auth_headers": dict(headers), "replace": True},
                       timeout=10).raise_for_status()
        logger.info("Bench: named sessions registered",
                    primary=primary.get("name", "primary"), secondary=secondary.get("name", "secondary"))

    def _fetch_passive_assets(self, client: httpx.Client) -> None:
        """Load static assets (JS bundles) through the proxy so the
        passive extractors see them. Not scanned, not scored."""
        for path in self.spec.get("passive_assets", []) or []:
            try:
                client.get(f"{self.base_url}{path}")
            except httpx.HTTPError as exc:
                logger.warning("Bench: passive asset fetch failed", path=path, error=str(exc))

    def _missing_discovered_routes(self) -> List[str]:
        expected = [str(r) for r in (self.spec.get("expect_discovered_routes") or [])]
        if not expected:
            return []
        seen = {str(e.get("path", "")) for e in self._scoped_entries()}
        return [r for r in expected if r not in seen]

    def _authenticate_juiceshop(self, client: httpx.Client, auth: dict) -> None:
        """Log in through the proxy and keep the JWT for authenticated endpoints."""
        resp = client.post(
            f"{self.base_url}/rest/user/login",
            json={
                "email": auth.get("email", "admin@juice-sh.op"),
                "password": auth.get("password", "admin123"),
            },
        )
        resp.raise_for_status()
        token = resp.json()["authentication"]["token"]
        self._auth_headers = {"authorization": f"Bearer {token}"}
        logger.info("Bench: Juice Shop authenticated", user=auth.get("email", "admin@juice-sh.op"))

    def _first_review_id(self, client: httpx.Client) -> str:
        """Resolve a real review _id (seeded MarsDB ids are random per instance)."""
        resp = client.get(
            f"{self.base_url}/rest/products/1/reviews",
            headers=self._auth_headers,
        )
        try:
            return str(resp.json()["data"][0]["_id"])
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            logger.warning("Bench: could not resolve a review id", error=str(exc))
            return "missing-review-id"

    def _resolve_body(self, client: httpx.Client, body: dict, url: str = "") -> dict:
        special = {
            "$first_review_id": lambda: self._first_review_id(client),
            "$user_token": lambda: self._page_token(client, url),
        }
        return {
            key: special[value]() if isinstance(value, str) and value in special else value
            for key, value in body.items()
        }

    @staticmethod
    def _page_token(client: httpx.Client, url: str) -> str:
        """The anti-CSRF token that a DVWA page puts in its own form."""
        match = _USER_TOKEN_RE.search(client.get(url).text)
        return match.group(1) if match else ""

    def _authenticate_dvwa(self, client: httpx.Client, auth: dict) -> None:
        login_page = client.get(f"{self.base_url}/login.php")
        match = _USER_TOKEN_RE.search(login_page.text)
        token = match.group(1) if match else ""
        client.post(
            f"{self.base_url}/login.php",
            data={
                "username": auth.get("username", "admin"),
                "password": auth.get("password", "password"),
                "Login": "Login",
                "user_token": token,
            },
        )
        # DVWA reads the difficulty level from the `security` cookie and sets one itself at
        # sign-in: replace it, because of two cookies with that name the first one wins.
        level = str(auth.get("security", "low"))
        for cookie in [c for c in client.cookies.jar if c.name == "security"]:
            client.cookies.jar.clear(cookie.domain, cookie.path, cookie.name)
        client.cookies.set("security", level, domain="127.0.0.1", path="/")
        shown = re.search(r"Security Level:\s*(?:</?\w+>\s*)*(\w+)", client.get(f"{self.base_url}/index.php").text)
        if not shown or shown.group(1) != level:
            raise RuntimeError(f"DVWA is not at level {level!r} (page says {shown and shown.group(1)!r})")
        logger.info("Bench: DVWA authenticated", user=auth.get("username", "admin"))

    def _drive_endpoints(self, client: httpx.Client) -> None:
        for ep in self.spec.get("endpoints", []):
            url = f"{self.base_url}{ep['path']}"
            method = ep.get("method", "GET").upper()
            headers = {**(self._auth_headers if ep.get("auth") else {}), **ep.get("headers", {})}
            try:
                query = self._resolve_body(client, ep["query"], url) if ep.get("query") else None
                if method == "GET":
                    client.get(url, params=query, headers=headers)
                elif method in ("POST", "PUT", "PATCH", "DELETE"):
                    kwargs = {}
                    if "json" in ep:
                        kwargs["json"] = self._resolve_body(client, ep["json"])
                    elif "form" in ep:
                        kwargs["data"] = self._resolve_body(client, ep["form"], url)
                    client.request(method, url, params=query,
                                   headers=headers, **kwargs)
                else:
                    logger.warning("Bench: unsupported method, skipping", method=method, path=ep["path"])
                    continue
                logger.info("Bench: drove endpoint", method=method, path=ep["path"])
            except Exception as exc:
                logger.warning("Bench: failed to drive endpoint", path=ep["path"], error=str(exc))

    # ── scanning ─────────────────────────────────────────────────────────────

    def _scoped_entries(self) -> List[dict]:
        scope = self.spec.get("scope", {})
        host_port = f"{scope.get('host', '')}:{scope.get('port', '')}"
        entries = httpx.get(f"{self.dashboard}/api/entries?limit=1000", timeout=10).json()
        return [e for e in entries if str(e.get("host", "")) == host_port]

    def _scoped_entry_ids(self) -> Set[str]:
        return {str(e["id"]) for e in self._scoped_entries() if e.get("id")}

    def _scan_driven_endpoints(self, pre_existing_ids: Set[str]) -> List[str]:
        # Scan only the entries this run just created (set-difference against the
        # snapshot taken before driving). A long-running proxy accumulates one
        # entry per driven endpoint per run; re-scanning the whole history would
        # enqueue hundreds of stale duplicates and never drain within the budget.
        # Match the query names too: reading a page's token requests the same path without them.
        driven = {(ep.get("method", "GET").upper(), ep["path"], frozenset(ep.get("query") or {}))
                  for ep in self.spec.get("endpoints", [])}
        entries = self._scoped_entries()
        # Enqueue at most ONE entry per (method, path). Driving an endpoint — plus
        # any redirect/retry the proxy captures — can leave several near-identical
        # entries for the same path in history; scanning all of them re-runs the
        # full multi-agent pipeline on duplicates of the same target. That does not
        # measure detection any better, but it multiplies the number of concurrent
        # scans fighting for the shared probe-concurrency pool, so time-based blind
        # probes (SLEEP/WAITFOR) starve and genuinely-injectable endpoints time out
        # non-deterministically (recall swung 40-80% run to run purely on how many
        # duplicate captures happened to exist). One representative per endpoint
        # keeps the load deterministic and the benchmark a clean per-endpoint TP/FP
        # measurement.
        seen_targets: Set[str] = set()
        ids: List[str] = []
        for entry in entries:
            names = frozenset(k for k, _ in parse_qsl(urlsplit(str(entry.get("url", ""))).query, keep_blank_values=True))
            if (entry.get("method"), entry.get("path"), names) not in driven:
                continue
            if str(entry.get("id")) in pre_existing_ids:
                continue
            target_key = f"{entry.get('method')} {entry.get('path')}"
            if target_key in seen_targets:
                continue
            seen_targets.add(target_key)
            ids.append(str(entry["id"]))
        missing = {f"{method} {path}" for method, path, _ in driven} - seen_targets
        if missing:
            raise RuntimeError(f"not captured, so not scanned: {', '.join(sorted(missing))}")
        resp = httpx.post(f"{self.dashboard}/api/scan", json={"ids": ids}, timeout=30)
        resp.raise_for_status()
        logger.info("Bench: enqueued scan", entry_count=len(ids))
        return ids

    def _wait_for_scan_drain(self, scanned_ids: List[str]) -> bool:
        # Wait only for the entries WE enqueued to leave the queue — not for the
        # whole queue to drain. A running proxy may have a large pre-existing
        # auto-scan backlog of unrelated traffic; blocking on that would time out
        # even though our targeted scans finished long ago.
        wanted = set(scanned_ids)
        if not wanted:
            return True
        deadline = time.monotonic() + self.scan_timeout
        in_flight: set = set()
        while time.monotonic() < deadline:
            queue = httpx.get(f"{self.dashboard}/api/scan-queue", timeout=10).json()
            in_flight = {item.get("id") for item in queue.get("pending", []) + queue.get("running", [])}
            remaining = wanted & in_flight
            if not remaining:
                # A worker finishes the queue item after it has persisted the
                # findings (add_finding runs before qs.finish). One extra poll
                # + grace makes the store read deterministic instead of racing
                # the final add_finding on a heavily loaded host.
                time.sleep(1)
                queue = httpx.get(f"{self.dashboard}/api/scan-queue", timeout=10).json()
                in_flight = {item.get("id") for item in queue.get("pending", []) + queue.get("running", [])}
                if not (wanted & in_flight):
                    logger.info("Bench: targeted scans complete", scanned=len(wanted))
                    return True
            logger.info("Bench: waiting for scan", remaining=len(remaining), total=len(wanted))
            time.sleep(3)
        logger.warning("Bench: scan-drain timeout reached", timeout=self.scan_timeout,
                       still_pending=len(wanted & in_flight))
        return False

    # ── scoring ──────────────────────────────────────────────────────────────

    def _collect_findings(self) -> Tuple[Dict[str, Set[str]], Dict[str, Set[str]]]:
        """Return (confirmed_by_path, review_by_path) for scoped active findings.
        Side effect: ``self.poe_by_path`` = best PoE per (path, attack)."""
        from dast.report.poc import derive_poe

        self.poe_by_path: Dict[str, Dict[str, int]] = {}
        ignore = set(self.spec.get("ignore_attack_types", []))
        findings = httpx.get(f"{self.dashboard}/api/findings", timeout=10).json()
        scope = self.spec.get("scope", {})
        host_port = f"{scope.get('host', '')}:{scope.get('port', '')}"
        confirmed_by_path: Dict[str, Set[str]] = {}
        review_by_path: Dict[str, Set[str]] = {}
        for f in findings:
            if str(f.get("host", "")) != host_port:
                continue
            attack = str(f.get("attack_type", ""))
            if attack in ignore:
                continue
            path = str(f.get("path", ""))
            if f.get("needs_review") and not f.get("confirmed"):
                review_by_path.setdefault(path, set()).add(attack)
            elif f.get("confirmed"):
                confirmed_by_path.setdefault(path, set()).add(attack)
                best = self.poe_by_path.setdefault(path, {})
                # The flattened row drops proof_level/extracted_data; the server
                # computed ``poe`` on the full finding — prefer it.
                poe = f.get("poe")
                if not isinstance(poe, int) or isinstance(poe, bool):
                    poe = derive_poe(f)
                best[attack] = max(best.get(attack, 0), poe)
        return confirmed_by_path, review_by_path

    def _collect_confirmed(self) -> Dict[str, Set[str]]:
        """Map path -> set of confirmed active attack_types on scoped endpoints."""
        confirmed_by_path, _ = self._collect_findings()
        return confirmed_by_path

    def score(self) -> BenchReport:
        report = BenchReport(target=self.spec["target"].get("name", self.base_url))
        confirmed_by_path, review_by_path = self._collect_findings()
        expected_union: Set[str] = set()
        expected_by_path: Dict[str, Set[str]] = {}

        for ep in self.spec.get("endpoints", []):
            expected = set(ep.get("expect", []))
            expected_union |= expected
            expected_by_path.setdefault(ep["path"], set()).update(expected)
            found_here = confirmed_by_path.get(ep["path"], set())
            report.endpoints.append(
                EndpointResult(path=ep["path"], expected=expected, found=found_here & expected,
                               min_poe=int(ep.get("min_poe", 0) or 0),
                               poe=dict(getattr(self, "poe_by_path", {}).get(ep["path"], {})))
            )

        # False positives: on explicitly listed endpoints (including safe
        # negative-control endpoints with `expect: []`), any confirmed attack
        # class not in that endpoint's `expect` is a false positive. On other
        # scoped paths, fall back to the spec-wide expected union.
        for path, attacks in sorted(confirmed_by_path.items()):
            allowed = expected_by_path[path] if path in expected_by_path else expected_union
            for attack in sorted(attacks):
                if attack not in allowed:
                    report.false_positives.append((path, attack))

        # Held-for-review findings are surfaced separately (not scored as TP or
        # FP) so deterministic runs can be compared directly against LLM runs.
        for path, attacks in sorted(review_by_path.items()):
            for attack in sorted(attacks):
                report.held_for_review.append((path, attack))
        report.missing_routes = self._missing_discovered_routes()
        return report

    def _collect_telemetry(
        self,
        pre_existing_ids: Set[str],
        scanned_ids: List[str],
    ) -> Dict[str, object]:
        """Count proxy-captured probe traffic and per-endpoint agent activity for this run."""
        entries = self._scoped_entries()
        by_id = {str(e.get("id")): e for e in entries if e.get("id")}
        new_entries = [e for e in entries if str(e.get("id", "")) not in pre_existing_ids]
        probe_entries = [e for e in new_entries if e.get("source") == "agent"]
        driven_entries = [e for e in new_entries if e.get("source") != "agent"]

        probes_by_path: Dict[str, int] = {}
        for probe in probe_entries:
            p = str(probe.get("path", ""))
            probes_by_path[p] = probes_by_path.get(p, 0) + 1

        scanned_paths: Set[str] = set()
        by_endpoint: List[Dict[str, object]] = []
        for entry_id in scanned_ids:
            entry = by_id.get(str(entry_id)) or {}
            path = str(entry.get("path", ""))
            method = str(entry.get("method", "GET"))
            scanned_paths.add(path)
            scan_outcome = entry.get("scan_outcome") if isinstance(entry.get("scan_outcome"), dict) else {}
            agents_ran = list(scan_outcome.get("agents_ran") or entry.get("scanned_attack_types") or [])
            ledger = entry.get("coverage_ledger") if isinstance(entry.get("coverage_ledger"), list) else []
            by_endpoint.append({
                "method": method,
                "path": path,
                "wire_probes": probes_by_path.get(path, 0),
                "ledger_entries": len(ledger),
                "agents_ran_count": len(agents_ran),
                "agents_ran": sorted(str(a) for a in agents_ran),
            })

        path_mutated_probes = sum(
            count for path, count in probes_by_path.items() if path not in scanned_paths
        )
        return {
            "probe_requests_total": len(probe_entries),
            "driven_requests_total": len(driven_entries),
            "path_mutated_probes": path_mutated_probes,
            "by_endpoint": by_endpoint,
        }

    # ── orchestration ─────────────────────────────────────────────────────────

    def run(self) -> BenchReport:
        self._configure_scope_and_mode()
        pre_existing_ids = self._scoped_entry_ids()
        with self._client() as client:
            self._authenticate(client)
            self._fetch_passive_assets(client)
            self._drive_endpoints(client)
        # Give the proxy a moment to persist intercepted entries.
        time.sleep(1)
        scanned_ids = self._scan_driven_endpoints(pre_existing_ids)
        if not self._wait_for_scan_drain(scanned_ids):
            # Scoring now would report every still-in-flight endpoint as a false
            # negative (observed: a real open_redirect landed ~1s after the
            # timeout). Refuse to publish a misleading recall number.
            raise RuntimeError(
                "scan drain timed out with probes still in flight — raise --scan-timeout"
            )
        report = self.score()
        report.telemetry = self._collect_telemetry(pre_existing_ids, scanned_ids)
        return report


def _output_of(*command: str) -> str:
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def provenance(spec: dict, usage: dict) -> dict:
    """What a result was measured with. Empty text means "could not be read"."""
    root = str(Path(__file__).resolve().parents[2])
    container = str(spec.get("target", {}).get("container") or "")
    image = _output_of("docker", "inspect", "--format", "{{.Image}}", container) if container else ""
    digests = _output_of("docker", "image", "inspect", "--format", "{{join .RepoDigests \" \"}}", image) if image else ""
    totals = usage.get("totals") or {}
    return {
        "commit": _output_of("git", "-C", root, "rev-parse", "HEAD"),
        "uncommitted_changes": bool(_output_of("git", "-C", root, "status", "--porcelain", "--untracked-files=no")),
        "target_image": digests.split(" ")[0] or image,
        "llm_models": usage.get("by_model") or {},
        "llm_calls": totals.get("calls", 0),
        "llm_cost_usd": totals.get("cost_usd", 0.0),
    }


def outcome(result: dict) -> dict:
    """The part of a JSON result that two runs on the same code and target must share."""
    return {key: result.get(key) for key in (
        "target", "deterministic", "endpoints", "false_positives", "held_for_review", "missing_routes")}


def differences(before: dict, after: dict) -> List[str]:
    one, other = outcome(before), outcome(after)
    lines = [f"{key}: {one[key]} -> {other[key]}" for key in one if key != "endpoints" and one[key] != other[key]]
    old = {(e["path"], tuple(e["expected"])): e for e in one["endpoints"] or []}
    new = {(e["path"], tuple(e["expected"])): e for e in other["endpoints"] or []}
    for path, expected in dict.fromkeys([*old, *new]):
        a, b = old.get((path, expected)), new.get((path, expected))
        if a != b:
            lines.append(f"{path}: " + (f"found {a['found']} poe {a['poe']} -> found {b['found']} poe {b['poe']}"
                                        if a and b else "in one result only"))
    return lines


def telemetry_delta(before: dict, after: dict) -> Optional[str]:
    """Human-readable probe-request delta between two benchmark JSON results."""
    old_t = before.get("telemetry") if isinstance(before, dict) else None
    new_t = after.get("telemetry") if isinstance(after, dict) else None
    if not isinstance(old_t, dict) or not isinstance(new_t, dict):
        return None
    old_p = old_t.get("probe_requests_total")
    new_p = new_t.get("probe_requests_total")
    if not isinstance(old_p, int) or not isinstance(new_p, int):
        return None
    diff = new_p - old_p
    pct = (diff / old_p * 100.0) if old_p > 0 else 0.0
    return f"probe_requests_total: {old_p} -> {new_p} ({diff:+d}, {pct:+.1f}%)"


def _print_report(report: BenchReport) -> None:
    print("\n" + "=" * 68)
    print(f"  VULN BENCHMARK — {report.target}")
    print("=" * 68)
    for ep in report.endpoints:
        for attack in sorted(ep.expected):
            mark = "TP " if attack in ep.true_positives else "FN!"
            poe = ""
            if attack in ep.true_positives:
                poe = f"  PoE={ep.poe.get(attack, 0)}" + (f" (min {ep.min_poe})" if ep.min_poe else "")
                if attack in ep.poe_shortfalls:
                    mark = "PoE!"
            print(f"  [{mark}] {attack:<8} {ep.path}{poe}")
    for path, attack in report.false_positives:
        print(f"  [FP!] {attack:<8} {path}")
    for path, attack in report.held_for_review:
        print(f"  [REV] {attack:<8} {path}")
    for route in report.missing_routes:
        print(f"  [ROUTE!] not discovered: {route}")
    print("-" * 68)
    print(
        f"  TP={report.total_tp}  FN={report.total_fn}  FP={report.total_fp}"
        f"  REV={report.total_held_for_review}  PoE_SHORT={report.total_poe_shortfall}"
    )
    print(f"  recall={report.recall:.0%}  precision={report.precision:.0%}")
    if report.telemetry:
        probes = report.telemetry.get("probe_requests_total", 0)
        mutated = report.telemetry.get("path_mutated_probes", 0)
        print(f"  probes={probes} (path_mutated={mutated})")
    print("=" * 68 + "\n")


def _report_to_dict(report: BenchReport, *, duration_s: float, deterministic: bool) -> dict:
    return {
        "target": report.target,
        "deterministic": deterministic,
        "duration_seconds": round(duration_s, 2),
        "total_tp": report.total_tp,
        "total_fn": report.total_fn,
        "total_fp": report.total_fp,
        "total_held_for_review": report.total_held_for_review,
        "total_poe_shortfall": report.total_poe_shortfall,
        "missing_routes": list(report.missing_routes),
        "recall": round(report.recall, 4),
        "precision": round(report.precision, 4),
        "telemetry": dict(report.telemetry),
        "endpoints": [
            {
                "path": ep.path,
                "expected": sorted(ep.expected),
                "found": sorted(ep.found),
                "true_positives": sorted(ep.true_positives),
                "false_negatives": sorted(ep.false_negatives),
                "min_poe": ep.min_poe,
                "poe": dict(sorted(ep.poe.items())),
                "poe_shortfalls": sorted(ep.poe_shortfalls),
            }
            for ep in report.endpoints
        ],
        "false_positives": [
            {"path": path, "attack_type": attack}
            for path, attack in report.false_positives
        ],
        "held_for_review": [
            {"path": path, "attack_type": attack}
            for path, attack in report.held_for_review
        ],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Live vuln-detection benchmark through the proxy.")
    parser.add_argument("--spec", required=True, help="Path to a ground-truth YAML spec.")
    parser.add_argument("--proxy-port", type=int, default=8080)
    parser.add_argument("--dashboard-port", type=int, default=8088)
    parser.add_argument("--scan-timeout", type=float, default=900.0,
                        help="Max seconds to wait for the scan queue to drain (default 900; "
                             "a full multi-agent pass on a slow host can exceed 5 minutes).")
    parser.add_argument("--min-recall", type=float, default=0.0,
                        help="Exit non-zero if recall falls below this threshold.")
    parser.add_argument("--deterministic", action="store_true",
                        help="Disable llm_planner/llm_validator/passive_ai via /api/scan-config before running.")
    parser.add_argument("--json-out", type=Path, default=None,
                        help="Optional path to write a JSON summary report for before/after comparisons.")
    parser.add_argument("--same-as", type=Path, default=None,
                        help="JSON result of an earlier run: exit non-zero if this run differs from it.")
    parser.add_argument("--max-false-positives", type=int, default=None,
                        help="Exit non-zero if more false positives are confirmed than this.")
    parser.add_argument("--max-probe-requests", type=int, default=None,
                        help="Optional ceiling on proxy-captured agent probe requests (regression gate for noise).")
    args = parser.parse_args(argv)

    spec_path = Path(args.spec)
    if not spec_path.exists():
        print(f"Spec not found: {spec_path}", file=sys.stderr)
        return 2
    spec = yaml.safe_load(spec_path.read_text())

    try:
        httpx.get(f"http://127.0.0.1:{args.dashboard_port}/api/status", timeout=5)
    except Exception as exc:
        print(f"Dashboard not reachable on :{args.dashboard_port} — start `uv run dast-ai proxy` first "
              f"({exc}).", file=sys.stderr)
        return 2

    bench = ProxyBench(
        spec, args.proxy_port, args.dashboard_port, args.scan_timeout,
        deterministic=args.deterministic,
    )
    before = json.loads(args.same_as.read_text(encoding="utf-8")) if args.same_as else None
    usage_url = f"http://127.0.0.1:{args.dashboard_port}/api/ai/usage"
    httpx.post(f"{usage_url}/clear", timeout=10).raise_for_status()
    started = time.monotonic()
    try:
        report = bench.run()
    except RuntimeError as exc:
        print(f"BENCH INCOMPLETE: {exc}", file=sys.stderr)
        return 2
    duration_s = time.monotonic() - started
    _print_report(report)
    result = {
        **_report_to_dict(report, duration_s=duration_s, deterministic=args.deterministic),
        "provenance": provenance(spec, httpx.get(usage_url, timeout=10).json()),
    }
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(result, indent=2) + "\n", encoding="utf-8")

    if report.recall < args.min_recall:
        print(f"FAIL: recall {report.recall:.0%} < required {args.min_recall:.0%}", file=sys.stderr)
        return 1
    if report.missing_routes:
        print(f"FAIL: {len(report.missing_routes)} expected route(s) not discovered", file=sys.stderr)
        return 1
    if report.total_poe_shortfall:
        print(f"FAIL: {report.total_poe_shortfall} TP(s) below their spec min_poe", file=sys.stderr)
        return 1
    if args.max_false_positives is not None and report.total_fp > args.max_false_positives:
        print(f"FAIL: {report.total_fp} false positive(s), at most {args.max_false_positives} allowed",
              file=sys.stderr)
        return 1
    probe_total = int(report.telemetry.get("probe_requests_total", 0) or 0) if report.telemetry else 0
    if args.max_probe_requests is not None and probe_total > args.max_probe_requests:
        print(f"FAIL: {probe_total} probe request(s) sent, at most {args.max_probe_requests} allowed",
              file=sys.stderr)
        return 1
    if before is not None:
        delta_line = telemetry_delta(before, result)
        if delta_line:
            print(f"  Telemetry delta vs {args.same_as}: {delta_line}")
    changed = differences(before, result) if before else []
    if changed:
        print("FAIL: differs from " + str(args.same_as) + "\n  " + "\n  ".join(changed), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
