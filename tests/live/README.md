# Live Vuln-Detection Benchmark

Measures the scanner's **true-positive / false-positive / false-negative rate**
end to end — through the running proxy and dashboard, against a real vulnerable
app — and reports per-class **recall** and **precision**.

This is the empirical counterpart to [`tests/evals/`](../evals/README.md): the
eval harness scores individual LLM decisions in isolation; this harness scores
the *whole pipeline* (proxy interception -> coordinator -> agents -> validation
-> dashboard) against ground truth. It is the deliverable that answers the
project's core bar — "does the tool find real, exploitable vulns with a low
false positive rate" — and makes per-class generalization something you can
*measure* rather than guess at.

**Opt-in.** It needs a running proxy, a configured AI provider, and a live
target, so it is NOT part of `uv run pytest`.

## How it works

1. Configures the proxy scope + AI mode via the dashboard API.
2. Authenticates to the target and drives each ground-truth endpoint **through
   the proxy** (never straight at the target, never by invoking agents directly)
   so the run exercises the exact production path.
3. Scans the intercepted entries via `POST /api/scan` and waits for the queue to
   drain.
4. Pulls `GET /api/findings`, keeps confirmed active findings on scoped
   endpoints, and matches them against each endpoint's `expect` set.
5. Prints TP / FN / FP and recall / precision.

## Run it

```bash
# 1. Start the proxy + dashboard (separate terminal), with an AI provider set.
uv run dast-ai proxy

# 2. Bring up the target.
docker run --rm -it -p 8081:80 vulnerables/web-dvwa   # visit once to create the DB

# 3. Run the benchmark.
uv run python -m tests.live.vuln_bench --spec tests/live/ground_truth/dvwa.yaml

# Optional: fail the run if recall drops below a floor (for CI-style gating).
uv run python -m tests.live.vuln_bench --spec tests/live/ground_truth/dvwa.yaml --min-recall 0.8

# Deterministic mode (disables scan-pipeline LLM toggles via /api/scan-config) + JSON report:
uv run python -m tests.live.vuln_bench --spec tests/live/ground_truth/dvwa.yaml \
  --deterministic --json-out /tmp/dvwa-report.json
```

## Verified deterministic baseline (`--deterministic`, zero LLM calls)

| Target | Spec | TP | FN | FP | REV | Recall | Precision |
|---|---|---:|---:|---:|---:|---:|---:|
| **DVWA** | `ground_truth/dvwa.yaml` | 6 | 0 | 0 | 0 | 100% | 100% |
| **OWASP Juice Shop** | `ground_truth/juiceshop.yaml` | 3 | 0 | 0 | 0 | 100% | 100% |
| **VAmPI** | `ground_truth/vampi.yaml` | 1 | 0 | 0 | 0 | 100% | 100% |
| **Total** | — | **10** | **0** | **0** | **0** | **100%** | **100%** |

`REV` (`held_for_review`) counts non-deterministic candidates held for human review when the
LLM validator is off (not scored as confirmed TP or FP). False positives are scored per
endpoint against that endpoint's `expect` set.

## Fixed twins

A scanner that reports everything has perfect recall, so the flaws are measured next to the
same routes without them. In these specs every `expect` is empty and any confirmed finding
is a false positive:

| Spec | Target |
|---|---|
| `ground_truth/dvwa_fixed.yaml` | DVWA at level `impossible`, same container |
| `ground_truth/vampi_fixed.yaml` | VAmPI started with `vulnerable=0`: `docker compose -f tests/live/docker-compose.yml up -d vampi-fixed` |
| `ground_truth/lab.yaml` | `uv run python -m tests.live.lab_app`: LDAP, XPath, SQL, loose comparison, DOM clobbering, SSRF and CRLF injection, each with its fixed twin |

`ground_truth/juiceshop_sign_in.yaml` measures the optional test of sign-in forms. A spec
turns on options that are off by default with `scan_config`.

```bash
uv run python -m tests.live.vuln_bench --spec tests/live/ground_truth/dvwa_fixed.yaml \
  --deterministic --max-false-positives 0
```

## Comparing two runs

The images are pinned by digest, and the JSON result records under `provenance` the commit,
whether there were uncommitted changes, the target's image, and the models, calls and cost
of the LLM. `--same-as earlier.json` makes the run fail when its outcome differs from an
earlier one; duration and provenance are not compared.

## Use a fresh proxy

The harness disables auto-scan so the scan queue holds only the entries it
explicitly enqueues (otherwise the proxy auto-scans all intercepted traffic —
including the probe requests the scan itself generates — flooding the queue).
It does NOT drain a queue that already had work in it: a long-running proxy that
has been auto-scanning unrelated traffic will still have that backlog competing
for workers, so the targeted drain can time out. Scoring stays valid (it reads
persisted confirmed findings), but for a clean, fast run start a **fresh
`uv run dast-ai proxy`** just before benchmarking.

## Ground-truth specs

One YAML per target under `ground_truth/`. Each lists the endpoints to drive and
the `expect`ed attack classes per endpoint (see `dvwa.yaml` for the schema, which
is documented inline). Add a spec per app to measure how detection generalizes:
Juice Shop, VAmPI, WebGoat, `testphp.vulnweb.com`, etc. Start lean and expand.

A finding is a **true positive** when its `attack_type` matches an endpoint's
`expect`; a **false negative** when an expected class is not confirmed; a **false
positive** when a confirmed active finding's class was not expected anywhere
(passive/informational classes are excluded via `ignore_attack_types`).
