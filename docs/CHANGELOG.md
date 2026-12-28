# Changelog

All notable changes to Frieren DAST-AI are documented here.
Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- **pop-up windows and file uploads in the explorer (`dast/proxy/spa_explorer.py`)** — the explorer follows
  dialogs and drawers that open without a change of URL, collects their links and, with form submission on,
  fills and sends their forms, including file inputs. It acts only inside the open dialog: the form behind it
  is not filled or sent, and a dialog is dismissed only by a control that does nothing but close it, or by
  loading the page again.
- **tool `browser_upload_file`, richer `browser_snapshot`** — the copilot attaches an in-memory file to a file
  input, and a snapshot reports the open dialog, alerts, tables and the requests the page just sent.
- **SSRF through a backend the caller names** — values such as `/r/<id>@<host>` or a `keyServer` parameter are
  recognised (`dast/discovery/backend_selector.py`), and the ssrf agent answers in place of that backend
  (`dast/scanners/mock_upstream.py`, JSON and SOAP) to prove whether the application fetches the URL it is given.
  A target on another machine needs `OOB_RESPONDER_HOST`; without it only the contact is proven, when interactsh is
  the OOB backend, or the value is just noted.
- **`file://` reads and loopback ports (`dast/agents/ssrf_sinks.py`)** — the ssrf agent proves a local file read by
  the content of the file, and tells open from closed loopback ports by the answers. Metadata services that
  answer by asking for their header are recognised, on Azure and Google Cloud.
- **source rule for fetched URLs (`dast/code_analysis/url_fetch_rule.py`)** — code analysis reports a server-side
  fetch whose URL comes from another service's response, from a host the caller chose or from the request, when
  the function does not check both the scheme and the host.
- **tools `find_backend_selectors`, `responder_set`, `responder_poll`, `responder_stop`** — the same by hand, for
  the copilot and MCP clients.
- **retest proves the finding again (`dast/triage/retest.py`)** — a retest runs the class's own agent
  on the same request, with a control request before and after, and answers `still_reproducible`, `fixed` or
  `cannot_confirm`. `fixed` also requires that the same agent had proven the finding before.
- **independent check of model-reported findings (`dast/triage/verifier.py`)** — findings recorded by
  the copilot are tested by the class's deterministic agent, which can raise their proof level.
- **variant search (`dast/triage/variants.py`)** — after a proven finding, sibling endpoints with the
  same shape are scanned for that class only. Off by default (`variant_hunt`).
- **coverage plan (`dast/coverage/plan.py`, Coverage tab)** — lists endpoint and class pairs that were
  not tested, is kept across restarts, and lets the operator waive a pair with a reason.
- **CVSS 3.1 (`dast/report/cvss.py`)** — score and vector for proven findings, set by code from the
  class and the proof, in reports and SARIF.
- **dollar cap for LLM spend** — a run stops calling the provider when the estimated cost reaches the
  limit; a model without a known price is charged at the highest known one.
- **testing hours (`dast/utils/scan_window.py`, Settings › Scope & Rules)** — automated traffic is sent
  only inside the authorised hours and waits outside them.
- **LLM record and replay (`dast/ai/llm_cassette.py`)** — `LLM_RECORD_FILE` writes calls with secrets
  removed to a 0600 file; `LLM_REPLAY_FILE` answers from it without a provider.
- **five agents** — `ldap` (CWE-90) and `xpath` (CWE-643) prove the injection by the logic of the
  query, `type_juggling` (CWE-1024) finds secrets compared by a loose operator, `dom_clobbering`
  proves the gadget in a browser, and `subdomain_takeover` (CWE-350) reports DNS aliases to a name
  that is free. It never claims the name.
- **vulnerable JavaScript libraries (`dast/plugins/vulnerable_components.py`)** — compares library
  versions with osv.dev. Off by default because it sends library names and versions to that service.
- **sign-in forms (`dast/ai/sign_in.py`)** — routes such as `/login` were skipped without a word. The
  scan now says so, and `test_sign_in` (off by default) tests the user name for query injection with
  the captured password, and the password for loose comparison.
- **class playbooks (`dast/playbooks/`, tool `get_playbook`)** — the copilot reads a short method for a
  class when it needs it: what to try beyond the agent, what is proof, and what only looks like it.
- **benchmark (`tests/live/`)** — images pinned by digest, fixed twins of the targets to measure false
  positives, a local lab target, provenance in every result, `--same-as` and `--max-false-positives`.
- **benchmark request volume and workflow routes (`tests/live/`)** — results count the probe requests under
  `telemetry`, `--max-probe-requests` fails a run above a limit, and `ground_truth/lab_workflows.yaml` measures
  multi-step forms, stored values and an application filter, each with a fixed twin.
- **encoding-aware match & replace (`dast/proxy/proxy_settings.py`)** — a body or URL rule can match the
  URL-decoded view of a percent-encoded request (`url-decoded` or `double-url-decoded`), so the operator
  writes `name=value` instead of `name%3Dvalue`. The engine decodes, replaces and re-encodes the same
  number of passes, and only when the match fired, so a rule that does not match leaves the request
  byte-for-byte. Exposed on the copilot `match_replace` tool and the Match & Replace editor.
- **match & replace dry run (`POST /api/settings/match-replace/validate`, "Test rule" button)** — says
  whether a rule is valid and, against a sample request (pasted inline or a history entry id), whether it
  would match and which bytes it would change, before the rule is saved.
- **form replay (`dast/chains/form_replay.py`, tool `form_replay`)** — replays a captured form submission with
  changed fields: it opens the form page for a fresh CSRF token, repeats the file upload the form depends on, and
  writes the body in its original encoding (form, double URL-encoded, multipart or JSON, arrays included). Only a
  request that is an upload is repeated, a body that cannot carry the change is refused instead of replaced, and
  every input is checked for destructive payloads before anything is sent. With `session_name` every step uses only
  that session's cookies and auth headers, and the call is refused when the session cannot authenticate.

### Changed
- **dashboard redesign (`dast/proxy/ui/`)** — a sidebar with seven areas replaces thirteen tabs; no function was
  removed. Extras is gone: source code is in Discover, the decoder, JWT and interactions in Test, FedRAMP in
  Findings > Reports. Scan queue and logs are in Overview, plugins and proxy setup in Settings.
- **findings** — a list by severity with a detail view. The original request is compared with the one that proved
  the finding: method, address, parameters, cookies, headers, body and response, with what changed marked.
  With a single recorded request it says so instead of building the other one.
- **right-click** — opens the dashboard's own menu everywhere, with the commands for what is under the pointer.
  Shift + right-click keeps the browser's menu.
- **themes** — dark and light, following the system unless one is chosen.
- **Traffic and Test** — History has fewer columns by default and its filters in a menu; Intercept shows what changed;
  Repeater compares a request with the previous one; an Intruder result opens in the Repeater with its payload.
- **Overview** — starts with what needs the user instead of listing every agent.
- **last step of a copilot run (`dast/ai/copilot/wrapup.py`)** — it was always shown an empty turn, so it could
  not know what had been proven. It now gets the real steps, its decision goes to the log, and it
  does not save again a flaw that an agent already saved on that endpoint.
- **copilot refusals** — a run that reported results and said "I will not send any writes" was taken for a
  refusal and paused until the operator answered. Only the opening of a reply counts now.
- **copilot steps without a comment (`dast/ai/copilot/session.py`)** — a step that named its tool but left
  out the explanatory `thought` was thrown away; a finding being recorded was lost with it.
- **copilot validation runs** — the copilot runs the automatic agent for the class first and tests by hand
  only what that agent did not settle.
- **recording a bypass (`dast/tools/record_finding_tools.py`)** — a proven bypass was refused when its
  evidence also described the refused control (wrong password: 401). It is accepted when it cites two
  captured successful responses of the same route; claims about tokens stay as strict as before.
- **copilot autonomous runs (`dast/proxy/api/copilot_service.py`)** — healthy runs were stopped with "no
  successful (2xx) responses" because the count read a field that does not exist.
- **copilot sessions (`dast/proxy/api/copilot_persist.py`)** — a session that had reached an endpoint was
  not saved, so it could not be resumed after a restart.
- **copilot endings (`dast/ai/copilot/`)** — a run that ends saying it proved a flaw, without having
  recorded it, gets one last step to record it, through the same checks.
- **scan tools (`dast/tools/scan_tools.py`)** — a scan that was skipped, cancelled or failed is reported
  to the copilot as "not tested"; it was reported as "safe".
- **refused requests (`dast/ai/providers.py`)** — when a current Claude model declines a request, the API's
  own fallback answers with another model. The activity log says when the planner was refused.
- **planner (`dast/ai/coordinator.py`)** — with the LLM planner on, a check was dropped when its single
  canary request showed nothing, so a scan could find less than without the LLM. SQL, NoSQL, LDAP, XPath
  and command injection, file inclusion, SSRF and open redirect now always run when the endpoint fits them.
- **copilot on local targets (`dast/utils/local_target.py`)** — `localhost` and `127.0.0.1` were always
  taken for a stand-in address, so the copilot could not test an application on the same machine and a
  finding there was saved on the wrong route. An address seen in the captured traffic is now real.
- **direct Claude API with current models (`dast/ai/providers.py`)** — newer models reject `temperature`
  and a forced tool, so every structured call failed. The request is now adapted to the model, with room
  for its thinking, and a refusal is reported as a safety block.
- **proof level is capped by who produced the evidence (`dast/report/poc.py`)** — text written by a
  model no longer counts as proof of impact, so reports may show fewer findings as validated.

### Security
- **dashboard: text from a target could run as script** — the "Explore" buttons of the app-context hypotheses put
  the endpoint and the model's text into an inline handler without escaping. A script there could read the captured
  traffic and drive the whole API.
- **a visited site could reach services on this machine (`dast/scanners/redirect_guard.py`)** — the passive CORS
  confirmation and the active plugins repeated a captured request, body included, and followed the site's
  redirect, so a page could post to a service that only listens on loopback. They no longer follow redirects,
  and the CORS confirmation repeats only GET, HEAD and OPTIONS. Senders that must follow them refuse to go from a
  public site to an internal address, and the proxy does not carry Frieren's own requests to its dashboard.
- **auto-scan: a public page could choose an internal target** — with AI mode on and no include rule in the scope,
  a request that a public page made to an internal address was scanned. It now needs an explicit scan or a rule.
- **dashboard: requests made by other sites are refused** — GET included, by `Sec-Fetch-Site`. Their answers could
  not be read, but could be timed. `/docs` and `/redoc`, which loaded a script from a CDN, are gone.
- **collaborator: strict check of redirect targets (`dast/utils/internal_url.py`)** — names such as
  `localhost.example.com`, an encoded line break or a backslash passed as internal, which made it an open redirect.
- **proxy: CA key and saved sessions are owner-only** — written as 0600, and older files are corrected
  when opened.
- **hidden text and control tokens in target content** — invisible Unicode and chat-template tokens are
  neutralised in what the model reads; the stored evidence is unchanged.
- **proxy: internal headers are honoured only with proof (`dast/proxy/internal_auth.py`,
  `proxy_server.py`)** — a request carrying `x-dast-source` or `x-dast-crawler` skipped intercept
  and match & replace and was labelled by its tag, and page JavaScript on a target could set those
  headers on its own requests. The proxy now honours `x-dast-source`, `x-dast-crawler` and
  `x-dast-payload` only from Frieren itself: HTTP clients (scanner, agents, copilot tools, replay,
  the MCP server) send a per-run secret as proxy credentials, and the browsers Frieren launches
  connect to a second, loopback-only listener. Any other request has the headers removed and is
  handled as ordinary browser traffic. The secret is never forwarded, stored in history or logged;
  separate Frieren processes read it from a 0600 file under `~/.dast-ai/run/`, removed when the
  proxy stops.
- **match & replace API ergonomics (`dast/proxy/api/settings_routes.py`)** — a rule posted nested under a
  `rule` key is refused with a 422 and the flat-body format, instead of being saved silently empty; a rule
  can be deleted by id in the path (`DELETE /api/settings/match-replace/{id}`) as well as in the body; and
  `GET /api/entries/{id}` now resolves the same entry as `/api/entry/{id}` so the consistent plural detail
  path no longer 404s.

### Fixed
- **injection missed after two clean endpoints (`dast/ai/coordinator.py`)** — a class with no signal on two paths
  of a host was dropped for the rest of it, so a SQL injection on the third endpoint was reported as safe. SQL,
  command, path, XPath, LDAP, NoSQL and template injection now always run where a parameter of the endpoint fits
  them. After two clean paths they start behind the short agents and do not repeat the headers and cookies they
  already tried on that host. On the local lab a clean endpoint scanned after that point takes 22-24 s with an id
  parameter and 35 s with a text one, instead of 12 s.
- **other flaws missed after two clean endpoints (`dast/ai/session_intelligence.py`)** — the same rule hid XSS, IDOR,
  SSRF, open redirect, XXE, prototype pollution, missing authentication or authorization, CSRF, race conditions,
  loose comparison, parameter pollution, deserialization, host header injection, DOM clobbering and secrets in an
  answer. They now run on every endpoint whose request calls for them. On the local lab a later clean endpoint gets 6
  more requests (2 s) with an id parameter, about 38 (18 s) with a text one and 50 (8 s) with a URL. XSS runs last
  there, so that a form with several fields still has time for the injection classes. CORS, JWT, cache poisoning and
  rate limit trust are still left out after two clean endpoints, and named.
- **prompt injection missed after two clean endpoints** — it now runs on every chat-like endpoint too, next to the
  other classes. It sends up to 158 more requests there, so a clean chat endpoint uses the whole scan time (120 s) and
  XSS may not finish; with several text fields SQL, NoSQL and command injection may not finish either. The result
  names them.
- **CRLF injection missed after two clean endpoints** — the discovery agent now runs on every GET endpoint with a
  query parameter. A clean endpoint with one parameter gets 5 or 6 more requests (1-2 s). Without a query parameter
  it is still left out after two clean endpoints, and named.
- **an agent cut off halfway was not mentioned** — when the scan time ends before a class is finished, the result
  now says so.
- **classes left out of a scan are named** — the scan queue, the log and the result given to the copilot list what
  was not tested and why (no signal on other paths, blocked by a firewall, no time left) next to `safe`.
- **payloads with a line break or a non-ASCII character were never sent** — the copy of the payload kept for
  the history (`x-dast-payload`) made the HTTP client refuse the whole request, and the class looked clean. It hit
  most XXE payloads and some LLM, NoSQL, command and template injection ones, and also any payload that begins
  or ends with a blank. The history now shows those characters as escapes (`\n`, `\xe9`); the payload sent to
  the target is unchanged.
- **a probe that could not be sent counted as a clean test** — the log now says how many probes of an agent were
  not sent and why, the class stays open in the coverage, and a retest no longer answers `fixed` from such a run.
  Payloads that no header can carry are listed as skipped.
- **CRLF injection was missed** — the payload was encoded twice, so the server got the text `%0d%0a` instead of a
  line break. It is now encoded once. The doubly encoded form is still sent, but only when the first answer
  shows a filter. The proof is now a `Set-Cookie` header of its own, which needs no AI check; the same text
  kept inside another cookie no longer counts.
- **dismissing a finding while the list was filtered** — could dismiss another finding of the same request.
- **source file viewer** — its Close button left the page covered.
- **agents cut off before finishing on a slow page** — when a host is busy, the turn goes to the agent that
  sent the fewest requests in this scan, so one that needs three requests is not left behind. The rule now
  also holds with more agents than request slots, and requests sent outside an agent keep their turn.
- **the first requests to a slow page timed out together** — each page now starts with one request in flight
  and speeds up while the answers stay fast. Race condition tests still send their requests together.
- **an agent that got no answer counted as a clean test** — when every request timed out, the class is now
  reported as not tested.
- **command injection missed behind another field** — each payload now goes to every field before the next
  payload, and a form's button is tested after the fields.
- **SQL injection that shows only valid or invalid SQL** — some queries answer the same for a true and a
  false condition. The SQL agent now also compares a valid function call with a misspelled and an
  unbalanced one, and reports the parameter when only the valid one is accepted.
- **a login's own token was reported as an exposed credential** — a token in the answer to a request that
  carries a password or a refresh token is not a leak. Passwords, secrets and API keys there still are.
- **GraphQL checks stopped when introspection is off** — a server that answers `__schema: null` crashed
  the GraphQL abuse agent, so batching, aliases, GET queries and nesting were never tested there.
- **the assistant could act as the previous account** — after a login change in the browser, the session
  now follows it. A value that the server already replaced is still ignored.
- **CSRF missed in APIs that accept JSON by the Accept header** — the forged request now sends the Accept that a
  cross-site page can set.
- **the assistant asked for a second login that was already saved** — it only saw login profiles. Saved sessions
  are now listed too, by name and role.
- **CSRF missed in apps that send X-Requested-With** — dropping that header proves nothing by itself, and the
  cross-site replay was skipped. The replay, which cannot carry it, now decides.
- **false NoSQL injection when a server repeats the rejected value** — an error that only echoes `$where` back
  is no longer a database error.
- **false "Plaintext Credential" for share links** — a field named only `token` counts from 16 characters on.
- **a hidden GraphQL schema looked like an empty one** — `graphql_introspect` now says that it is disabled and
  returns the captured operations to replay.
- **an unattended run waited for a login until its time ran out** — it still asks, but goes on after two
  minutes with the captured session or with what needs no login.
- **a login cookie was not used when the app runs on a port, or when only the browser had it** — cookies
  are kept by hostname now, and one that appears only in the operator's own requests (a login made before
  the proxy was on, a cookie written by the page's script) is learned from them. Tool probes never add one.
- **a login token was not used when the app runs on a port** — the token was stored under
  `127.0.0.1:3000` and looked up under `127.0.0.1`, so requests went out without it. It is stored by
  hostname now, and `idor_probe` and `authz_differential_probe` send it too, only to its own host.
- **numeric parameters with the value 0 or 1 (`dast/ai/coordinator.py`)** — `?id=1` was read as an
  on/off switch, so a request with that parameter alone was not tested for SQL injection or IDOR.
- **coverage: one host could overwrite another (`dast/coverage/ledger.py`)** — the key ignored the host.
  A test blocked by sign-in now stays open instead of counting as not applicable.
- **session import rejected files Frieren itself exported (`dast/proxy/dashboard_server.py`,
  `session_routes.py`)** — 1.0.0 checks every imported entry, but against fixed lists of methods and
  sources that lacked values Frieren records (`source: "discovery"`, `param-mining`, `probe-diff`,
  `TRACE`/`TRACK` probes), and one such entry failed the whole file with 400. Method, source and
  origin are now checked by shape, the type checks are unchanged, and an invalid entry is skipped
  and reported (`skipped`, `errors`) while the rest import. A file with no valid entry answers 400
  and leaves the current history untouched. Loading a saved session uses the same filter. Entry ids
  must be plain tokens and URLs may be up to 64 KiB.
- **imported entries lost their `origin` (`dast/proxy/session_store.py`)** — `ProxyEntry.from_dict`
  dropped it, so out-of-scope entries lost the tool that sent them.
- **history source filter hid entries from tools without a checkbox
  (`dast/proxy/ui/js/10-state-core.js`)** — `discovery`, `param-mining`, `probe-diff` and `replay`
  rows were never shown. They follow the Scan or Proxy checkbox, and the first three have their own
  tag.
- **open-redirect probes lost responses with a `Location` httpx cannot parse
  (`dast/scanners/active_checks.py`)** — httpx builds the follow-up request for every 3xx and raises
  on values such as `https:host` or a tab-prefixed URL, which browsers do navigate; `_send` returned
  nothing and the redirect could not be reported. The redirect response is kept and returned.
- **open-redirect agent stopped on a probe without a response
  (`dast/agents/open_redirect_agent.py`)** — a blocked request, dead host or timeout raised and
  ended the run; the probe is skipped.
- **onboarding dialog always showed proxy port 8080 (`dast/proxy/ui/js/98-onboarding.js`)** — it
  read an element that does not exist. The address comes from `/api/status`, as in the Settings tab.

## [1.0.0] - 2026-12-10

Versions 0.8.2 and 0.9.0 were development versions and were never released.

### Added
- **validator: Closed-Question Judge in `red_team.py` + `schemas.py`** — `RED_TEAM_SCHEMA` now
  requires six factual boolean `judge_answers` (`payload_reached_sink`,
  `response_context_allows_impact`, `differs_from_clean_or_safe_behavior`,
  `no_visible_mitigation`, `concrete_impact_evidenced`, `ambiguous_evidence`). Python code
  (`_decide_from_judge()`) owns the final fail-closed verdict instead of trusting a free-form
  LLM `confirmed` flag, while keeping backwards-compatible fallback for legacy mocks.
- **scanner: deterministic Anti-Self-Targeting Guard (`active_checks.py`, `runner.py`)** —
  registers Frieren's own local `dashboard_port` and `proxy_port` at startup and blocks both
  direct probes in `_send()` and 3xx redirects via an `httpx` request event hook, without
  blocking legitimate local targets on other ports (e.g. `:3000`, `:8081`, `:5001`).
- **discovery: passive JS route & source map extractor (`dast/plugins/js_route_extractor.py`)** —
  auto-loaded `ProxyPlugin` that passively extracts API routes (`fetch`, `axios`, high-signal
  API path literals, capped at 30/bundle) and `//# sourceMappingURL=` targets from in-scope
  JavaScript responses into `record_discovery_hit()`, and deterministically confirms exposed
  `.js.map` files (`CWE-540`). `SessionStore._NOISE_EXTENSIONS` narrowed from `.map` to
  `.css.map` so `.js.map` traffic is captured.
- **idor: deterministic multi-account IDOR/BOLA oracle (`cross_session_idor_agent.py`)** —
  adds unauthenticated boundary check (`401/403` vs public endpoint rejection), distinct
  credential verification, explicit object-ID extraction (excluding self-scoped `/api/me`),
  and deterministic JSON owner/PII leak proof (`bypass_validation=True`, zero LLM calls when
  proven; LLM fallback retained for ambiguous responses).
- **live benchmark: `--deterministic` and `--json-out` flags (`tests/live/vuln_bench.py`)** —
  disables all scan-pipeline LLM toggles via `/api/scan-config`, tracks `held_for_review`
  (`REV`), scores false positives per endpoint, and writes machine-readable JSON reports.
- **Makefile: portable core (`Makefile`, `scripts/doctor.sh`, `scripts/mkhelper.sh`)** — works
  with GNU make 3.81 (macOS) and 4.x, on Linux/macOS, arm64/x86_64, POSIX sh recipes only.
  Bare `make` now shows a help generated from the targets. New targets: `bootstrap` (installs
  uv without sudo), `deps`, `browsers` (`WITH_DEPS=1` installs Chromium's Linux libraries on
  apt systems), `env`, `hooks`, `imports`, `doctor` (OK/WARN/FAIL environment check, never
  prints secrets), `update`, `ci` (what CI runs), `run`/`stop` aliases, `status`, `version`,
  `clean`. `HOST_OS`/`HOST_ARCH` are detected for later packaging targets.
- **Makefile: scanner installers, CA trust, desktop arch (`scripts/tools.sh`, `scripts/ca_trust.sh`)** —
  `secrets-tools` installs the pinned gitleaks 8.18.4 / trufflehog 3.100.1 into `TOOLS_BIN`
  (sha256-verified before extraction, no sudo); `doctor` warns on a missing or drifted scanner.
  `ca-path` / `ca-trust` / `ca-untrust` print the trust-store recipe for macOS, Debian/Ubuntu,
  Alpine, Fedora/RHEL and Arch, and only run it with `CONFIRM=1` (root steps are printed, never
  elevated). `desktop-dist*` take `ARCH=arm64|x64|universal` (universal: macOS only) with host
  guards. `desktop/package.json` license is now `Apache-2.0`, matching `LICENSE`.
- **AI settings: Test connection (`POST /api/ai/test`, `bedrock_client.check_connection`)** —
  a "Test connection" button next to Apply Provider sends one tiny completion to the applied
  provider and model (optional `tier`: active / fast / validation) through the scanners' own
  client path, with a 20 s timeout and no retries or failover, and shows
  `OK · model · latency` or a classified failure (`auth`, `not_found`, `rate_limited`,
  `unreachable`, `timeout`, `refused`, `bad_request`, `server_error`, `bad_response`,
  `not_configured`, `failed_over`, `busy`, `error`) with a hint. It does not count toward the
  LLM call budget, is not blocked by the AI feature toggles, never returns provider error text,
  and reports `failed_over` (not OK) when calls are being served by a fallback provider.
- **AI settings: generic `AI_BASE_URL` / `AI_API_KEY` and the `ollama` provider
  (`dast/config.py`, `bedrock_client.py`)** — the generic pair fills the configured
  `AI_PROVIDER`'s own base URL / key when those are unset (ignored by bedrock; the gateway
  takes only the URL); the provider-specific variables still win and a failover provider never
  receives them. `AI_PROVIDER=ollama` is the OpenAI-compatible provider at
  `http://localhost:11434/v1` (overridable by `AI_BASE_URL` / `OPENAI_BASE_URL`) and never
  sends `OPENAI_API_KEY`; the dashboard's Local model choice now saves as `ollama`, so a stored
  cloud OpenAI key is no longer used for the local server.
- **Exploration Copilot (`dast/ai/copilot/session.py`, `dast/proxy/api/copilot_service.py`)** — a
  conversational agent in a new Copilot tab. Each turn it runs one tool from the shared tool layer
  or replies, and it pauses for the operator to approve an out-of-scope host, log in through a
  browser handoff, or give direction. Sessions stream over `/ws/copilot`, a pause banner shows on
  every tab, requests reuse the session already in the proxy cookie jar, and its `send_request`
  traffic is tagged `copilot` in proxy history (badge and filter).
- **copilot: autonomous runs (`POST /api/copilot/autonomous`)** — the copilot keeps taking turns
  toward an objective on the given focus hosts until it declares completion or reaches the
  tool-call, wall-clock or no-progress budget; an optional login profile seeds the session. Runs can
  be paused, resumed and stopped, and a need-human reply becomes a guidance pause. AI mode is
  switched on for the run and restored afterwards; `session_safe` skips that and caps crawls at 20
  clicks for single-session targets. "Refresh Session" re-reads cookies from the proxy jar.
- **copilot: complete mode (`mode: "complete"` on `POST /api/copilot/autonomous`)** — a run is not
  accepted as complete while a REST endpoint is unscanned, a GraphQL operation untested or a UI
  route unexplored. Breadth is driven by code, per in-scope host: explore until the route frontier
  drains, `scan_surface` to exhaustion, then the GraphQL and evidence-routed tests; the LLM turns
  that follow are pointed at business-logic, auth and access-control depth. Default budgets rise to
  24 h / 2000 tool calls unless the caller sets one.
- **copilot: read-only mode (`dast/utils/read_only.py`)** — `read_only` on an autonomous run: a
  network guard on the agent browser and the crawler lets only GET/HEAD/OPTIONS (and GraphQL query
  POSTs, never mutations) leave the machine, probe and attack tools are refused, the crawler skips
  action buttons and form submits, and AI auto-scan is off for the run.
- **copilot: validation-only runs and parallel batches (`POST /api/copilot/validate-batch`)** —
  `validation_only` confines a run to confirming one finding: no automatic breadth, breadth tools
  hidden from the menu, and `complete` accepted without the coverage gate. The batch endpoint
  launches one such run per item in parallel; each session has its own browser and takes cookies and
  Bearer only from its own named session, so runs on different accounts do not share state. Unknown
  body keys are rejected and `profile` is accepted for `profile_slug`.
- **shared tool registry and MCP server (`dast/tools/`, `dast/mcp/server.py`)** — one registry of
  tools (`send_request`, history, findings, encoding, OOB, recon, login-profile and report-triage
  tools) drives the copilot and is exposed to external MCP clients by `dast-ai mcp`, a stdio server
  that talks to a running proxy and dashboard. An out-of-scope send from an MCP client waits for the
  operator's Allow Once / Always Allow Host / Deny in the dashboard. A plugin marketplace manifest
  (`.claude-plugin/marketplace.json`, `plugin/`) is included.
- **Copilot session resume (`dast/proxy/api/copilot_persist.py`)** — each copilot session
  (conversation, scratchpad, todolist, autonomous counters) is saved to
  `~/.dast-ai/copilot_sessions/` after every turn (0700, last 30 kept). After a restart, sessions
  are restored; running autonomous runs come back as `interrupted` and `POST
  /api/copilot/session/{sid}/continue` (MCP `resume_copilot_session`) resumes them with the original
  objective and budget.
- **Recurring autonomous runs (`dast/proxy/scheduler.py`, `api/schedule_routes.py`)** — a running
  proxy starts saved autonomous runs every N minutes (minimum 5), managed by `/api/schedules` and
  `dast-ai schedule list|add|remove|enable`, stored in `~/.dast-ai/schedules.json`. The run body
  goes through the same validation as `/api/copilot/autonomous`; a schedule never overlaps itself.
  `DAST_SCHEDULER=0` stops firing schedules.
- **SPA explorer (`dast/proxy/spa_explorer.py`, `ui_route_graph.py`, `explore` tool)** — a
  frontier-driven traversal that visits every discovered route instead of stopping after a dozen
  clicks: it waits for the app to render, opens hover/dropdown menus, descends open shadow DOM,
  follows `routerLink`/hash routes, clicks onClick-only and ARIA-role navigation, and never clicks
  destructive controls. The visited/frontier route graph is kept on the session (`GET
  /api/ui-routes`, live readout in the Copilot panel); the crawl worker's `exhaustive` mode uses it.
  Filling and submitting forms with benign canaries is opt-in (`submit_forms`).
- **explorer: vision navigation fallback (`dast/proxy/vision_nav.py`)** — with the `vision` flag, a
  page where the link, DOM and accessibility passes find no new route is screenshotted and the
  fast-tier multimodal model returns the navigation controls to click by coordinate. `invoke()` /
  `invoke_json()` accept `image_b64` for it (not for the `openai` / `glm` providers). Complete mode
  turns it on only after a normal explore of a host found no routes.
- **login profiles (`dast/profiles/`, Discovery > Logins)** — per-host profiles under
  `~/.dast-ai/profiles/` with encrypted credentials and saved session, a login flow that can be
  recorded and replayed (`/api/login-flow/*`), and scan-time re-authentication that replays the flow
  and falls back to the saved session. A profile can carry a privilege level (unauthenticated / low
  / medium / high / admin) and capture its session from the proxy cookie jar (Quick Capture).
  `DAST_PROFILES_KEY` supplies the encryption key from the environment.
- **adaptive login cascade (`dast/browser/login_cascade.py`, `dast/browser/login_strategies/`)** —
  one login path behind the copilot, the `browser_login` / `browser_login_adaptive` tools and `POST
  /api/login/adaptive`. After a still-valid saved session is reused, the order is: deterministic
  form fill (two-step and SSO forms, scored submit control, open shadow DOM), then a POST of the
  credentials to the app's JSON auth endpoint when the form cannot be reached (iframe, closed shadow
  root), then an LLM driving snapshot/fill/click one schema-forced action at a time. Navigation is
  scope-gated; MFA and CAPTCHA are reported, never brute-forced. Strategies sit in a registry; a
  saved session that still verifies is reused before any login.
- **login journal (`dast/session/login_journal.py`)** — every login attempt's outcome and, on
  success, its shape (strategy, auth endpoint, body variant) is appended per host under
  `~/.dast-ai/login_journal/`, never secrets. The cascade tries a host's last winning strategy first
  and the SPA strategy its last known-good endpoint.
- **TOTP auto-fill for test accounts (`dast/profiles/totp.py`)** — login profiles flagged as test
  accounts can store an encrypted TOTP seed that is auto-filled at the MFA challenge in headed and
  headless modes (and through the dashboard adaptive-login route), eliminating manual OTP entry for
  disposable accounts. The seed is used only when `test_account=True`; the API validates it and
  never returns it. The SSO domain list is env-extensible (`DAST_SSO_DOMAINS`) so no internal
  hostnames are committed.
- **Named sessions over the API (`dast/proxy/api/browser_routes.py`,
  `dast/session/session_diff.py`)** — `POST /api/named-sessions` registers an identity from
  cookies/headers without a browser. `GET /api/named-sessions/diff` compares two sessions by
  identity cookies, auth headers and JWT claim names (never values); `cross_session_idor`, `bfla`
  and `authz_ladder` are skipped when two sessions are the same identity.
- **OIDC and SAML session upkeep (`dast/session/sso_tracker.py`, `oidc_refresh.py`,
  `sso_relogin.py`)** — OIDC authorization-code flows and SAML ACS posts are recognised in captured
  traffic. A scan Bearer issued by an observed OIDC flow that is about to expire is refreshed with
  the app's own refresh grant and client authentication (sent directly, never through the proxy). An
  expired SAML session, or an OIDC flow whose refresh token was rejected, requests one re-login
  through the re-auth breaker; assertions are never re-posted.
- **Bearer handling in scans (`dast/session/auth_provider.py`, `check_target_adapter.py`)** — a
  captured Bearer is swapped for the freshest one on the host shortly before it expires (min(30 s,
  10 % of its lifetime)) instead of after probes start failing with 401. SPAs that keep the JWT in
  localStorage/sessionStorage are covered: the captured storage state is searched, preferring access
  tokens over ID tokens and never returning a refresh token.
- **Sub-app Bearer map and session priming (`dast/session/subapp_map.py`,
  `dast/tools/prime_tools.py`)** — a local, uncommitted config (`subapp_map.example.json` ships)
  maps request-path prefixes to the service and JWT field whose Bearer must be attached. On a 403
  the copilot primes the sub-app session cookie (`prime_session`) and, failing that, opens the
  activation page so the SPA mints a working token, then retries once; activation pages are learned
  from the Referer of the first authenticated call, and a token captured from traffic is preferred
  over one minted from the session endpoint.
- **Cross-host / integration token graph (`dast/session/auth_provider.py`)** — Bearer selection
  gained a cross-host fallback: when no same-apex token exists, a token minted on a sibling host
  grouped by the service graph (shared issuer/parent/cookie) is attached if its `aud` allows the
  presenting host, so an identity/SSO or integrated-service token is no longer withheld and the
  request 403s. The same-apex path is unchanged and always wins.
- **Automatic API-to-browser fallback (`dast/session/transport_capability.py`)** — when
  `send_request` still gets a 401 after the Bearer refresh, the request is re-issued through the
  live browser session (which carries the SPA's in-memory token), within the same read-only gate. A
  browser success is stored as a per-host `prefer=browser` capability, shown in the context brief
  and exposed as `get_transport_capability` / `record_transport_capability`.
- **Bearer-refresh ladder with short-TTL re-mint (`dast/ai/copilot/session.py`,
  `dast/browser/agent_browser.py`)** — the proactive poll, reactive refetch and full relogin are one
  escalation ladder (`refresh_bearer`: RESCAN → WAIT_SPA → REFETCH → RELOAD → RELOGIN) with a
  cost-proportional cooldown, so a burst of 401s can no longer trigger a relogin flood. A RELOAD
  tier reloads the SPA to force a client re-mint for short-TTL in-memory tokens; `AgentBrowser`
  exposes a stable `current_url` the location-gated tiers depend on.
- **durable browser auth state (`dast/proxy/auth_state_store.py`, `browser_session.py`)** — the SPA
  crawler and explorer seed their browser from the Browse login's Playwright `storage_state`
  (httpOnly cookies and localStorage), with the proxy cookie jar as fallback; with the jar alone
  some apps were crawled logged out. The state is written to `~/.dast-ai/auth_storage_state.json`
  (0600) and reloaded at startup, so a login survives a proxy restart; cookies Playwright would
  reject are dropped.
- **startup authorization gate and `--authorized` (`dast/authorization.py`, `dast/cli.py`)** —
  `dast-ai proxy` asks the operator to confirm they are authorized to test the targets and exits if
  they decline; `--authorized` (or `make proxy AUTHORIZED=1`) skips the prompt. The desktop app asks
  the same question in a native dialog before starting the backend, can remember the answer per
  machine (tray item "Reset authorization prompt"), and honours `AUTHORIZED=1`. Once declared, the
  copilot is told not to hand turns back for re-confirmation; the per-host scope gate stays.
- **WebSocket relay, capture and replay (`dast/proxy/ws_relay.py`, `ws_replay.py`,
  `api/websocket_routes.py`)** — the proxy stripped `Upgrade` as a hop-by-hop header, so WebSocket
  handshakes never upgraded. `Upgrade: websocket` requests are now relayed over a raw socket,
  recorded as a 101 history entry, and their messages captured per connection (200 connections, 1000
  messages, 64 KiB per message; out-of-scope sockets are relayed but not captured). A new Proxy >
  WebSockets sub-tab lists connections and messages and replays an edited client message on a fresh
  socket, optionally after the messages captured before it; replays refuse out-of-scope,
  self-targeting and dead hosts. CONNECT tunnels that do not start with a TLS ClientHello (plain
  `ws://`) are served as cleartext HTTP.
- **ws_injection agent (`dast/agents/ws_injection_agent.py`)** — replays each captured JSON (or
  socket.io `42[...]`) client message as a baseline, then injects SQLi and XSS payloads into each
  string or number field (auth-token keys skipped) on a fresh socket. A SQL error absent from the
  baseline is confirmed; an unencoded reflection is reported unconfirmed for the validator.
- **Durable traffic archive (`dast/proxy/traffic_store.py`)** — every proxied exchange is also
  written, off the proxy thread, to a SQLite archive with full-text search over URL, headers and
  bodies (`~/.dast-ai/traffic.db`, created 0600 with its WAL files; bodies capped at 1 MB, oldest
  rows pruned). `/api/history/archive/*` and the "Past runs" button search earlier runs.
  `DAST_TRAFFIC_DB=0` disables it.
- **HMAC re-sign rewrite rule (`dast/proxy/proxy_settings.py`)** — a `hmac` match&replace rule
  recomputes a signature header from a template (`{method}`, `{path}`, `{query}`, `{body}`,
  `{header:NAME}`) after every other rule. The key is masked in every settings response and the
  settings file is written 0600; encoded bodies are left alone.
- **`dast-ai proxy-env` (`dast/proxy/proxy_env.py`)** — prints `HTTP(S)_PROXY` plus the CA variables
  curl/OpenSSL, Python requests, Node, Git, pip and the AWS CLI read (a combined public-roots +
  Frieren bundle where the variable replaces the system store), so command-line tools route through
  the proxy without TLS errors. Also served as `GET /api/proxy-env`.
- **nmap and nuclei import (`dast/importers/scan_output_import.py`)** — `POST
  /api/history/import/nmap` (XML) turns each open HTTP(S) service into a history entry; `POST
  /api/history/import/nuclei` (JSONL) turns each finding into an unconfirmed candidate queued for
  the scan pipeline, so Frieren re-tests it against the live target. Re-importing the same output
  adds nothing. MCP tool `import_scan_output`.
- **intercept: original vs modified diff (`dast/proxy/intercept_store.py`)** — an intercepted
  request or response keeps a snapshot of how it first arrived, and the intercept editor has a Diff
  toggle showing a line-by-line diff against the current edit.
- **global HTTP-history search (`dast/proxy/history_search.py`, `/api/history/search`)** — searches
  method, URL, status, headers and full bodies of stored entries, replacing the client-side filter
  on the path.
- **attack-chain validation (`dast/chains/`, `validate_chain` tool)** — runs ordered multi-step
  chains where later requests use values extracted from earlier responses (`{{var}}`), with a
  control step that must fail. Every step passes the scope and payload-safety gates before it is
  sent, tokens and cookies are redacted in the evidence, and the result is confirmed / refuted /
  needs_auth / blocked / error. A chain is given as a spec or planned by the LLM from report text.
- **`sqli_probe` tool (`dast/tools/sqli_probe_tools.py`)** — an LLM-free SQL injection probe of one
  parameter or GraphQL variable (dotted paths reach nested input fields): error, timing and
  boolean/status differentials, read-only `version()`/`database()`/`user()` proof, and `mode`
  `blind_boolean`, `blind_time`, `error_visible` or `oast` extraction. Injects into query, body,
  cookie or an `xml_body` element (optional XML-entity encoding), and sets severity by DBMS.
- **`xss_probe` tool (`dast/tools/xss_probe_tools.py`, `dast/triage/xss_context.py`)** — injects a
  marker, classifies the reflection context (HTML, attribute, JS string, href, AngularJS expression
  or `$parse` sink, raw HTML under CSP), picks or builds the matching payload and confirms only on a
  marker-matched `alert()` dialog in the agent browser. AngularJS sandbox escapes are built from
  primitives; raw HTML under CSP is returned as needs-review with an exploit-server PoC, not
  confirmed.
- **Deterministic `web_cache_deception_probe` and `prototype_pollution_probe` tools
  (`dast/tools/web_cache_deception_tools.py`, `dast/tools/protopollute_tools.py`,
  `dast/triage/protopollute.py`)** — WCD maps path permutations of an authed endpoint, detects a
  cacheable candidate, and confirms (CWE-525, secret redacted) only when the victim's data survives
  an anonymous re-read; prototype pollution pollutes a sentinel via URL vectors, verifies
  `Object.prototype` was polluted in the live page, then walks a gadget library to a JS-exec sink
  confirmed on a marker-matched dialog (CWE-1321).
- **`graphql_scope_probe` tool (`dast/tools/graphql_scope_probe_tools.py`)** — varies enum arguments
  on a GraphQL operation and compares record counts to detect fail-open filter / enum-based
  access-control bypasses, auto-detecting enum arguments from the cached schema and counting across
  pagination/relay/nodes/edges/array shapes.
- **`authz_differential_probe` tool (`dast/tools/authz_diff_tools.py`)** — a single-session,
  deterministic same-owner BOLA differential: fires one operation against a resource the caller owns
  (control) and another tenant's resource (target) and classifies the pair (INCONCLUSIVE / NOT
  CONFIRMED / CONFIRMED / NEEDS REVIEW) with no LLM, recording only on CONFIRMED. Takes cookies from
  the freshest proxy-history entry for the host, matching sibling subdomains that share a parent
  domain so a cross-subdomain session is found.
- **race_condition_probe and graphql_mutation_probe tools (`dast/tools/`)** — `race_condition_probe`
  fires N identical requests at once and flags more than `max_success` successes (non-GET refused in
  read-only mode). `graphql_mutation_probe` builds one mutation from the introspected schema; it is
  a dry run unless `confirm_destructive` and `disposable_tenant` are both set, and is refused in
  read-only and session-safe modes.
- **jwt_agent signature control (`dast/agents/jwt_agent.py`)** — before the forged variants, the
  original token is replayed with a bit-flipped signature; if it is served, one "JWT Signature Not
  Verified" finding (CWE-347) is reported instead of crediting alg:none or weak-secret variants. A
  forged variant counts as accepted only when served with status < 400.
- **copilot tools for proof (`dast/tools/`)** — `record_finding` writes a confirmed finding to the
  Findings tab (`POST /api/findings/manual` for MCP callers) with an optional `steps` request chain;
  `idor_probe` runs a write / read / control differential and records the result;
  `verify_reflection` classifies a payload as rendered raw, encoded or stripped; `match_replace`
  adds proxy rewrite rules that are removed when the session ends; six `browser_*` tools drive forms
  with single-use CSRF tokens; `send_request` reports `reflections` and every `set_cookies`.
- **copilot tools for scanning and recon (`dast/tools/`)** — `crawl` (one SPA crawl of an in-scope
  seed), `run_scan` (full active scan of one observed endpoint), `scan_surface` (scans every
  observed, untested in-scope endpoint, one request per endpoint template), `graphql_introspect`,
  `graphql_sweep` (exercises every query and mutation field; mutations are sent with empty
  variables) and `get_history` filters (`method`, `path`, `source`, `newest_first`, `entry_id`).
  `graphql_sweep` falls back to the browser when its canary batch is auth-blocked, and `reset`
  clears the tested-operation ledger so the same endpoint can be swept again under another account.
- **copilot: GraphQL tested on discovery; `graphql_fuzz` tool (`dast/tools/graphql_fuzz_tools.py`)**
  — the driver introspects and sweeps a GraphQL endpoint as soon as it shows up in the run's
  traffic. When introspection is disabled, `graphql_fuzz` fuzzes the variables of operations
  captured in history and flags diverging responses; captured operations are a coverage dimension.
  `graphql_sweep` probes a 5-operation canary batch first and stops early when most probes are
  auth-blocked.
- **copilot tools: `test_unauth`, `graphql_type_info`, `graphql_find_sensitive`, `get_bearer_token`
  (`dast/tools/http_tools.py`, `graphql_tools.py`)** — `test_unauth` sends a request with Cookie,
  Authorization, CSRF and API-key headers stripped; `graphql_type_info` reads one type from the
  cached schema (`filter`, `limit`); `graphql_find_sensitive` lists fields named like secrets;
  `get_bearer_token` reports a host's token status and expiry. `send_request` gains
  `follow_redirects` and returns up to 500 KB of body.
- **copilot: named-session and multi-user IDOR tools (`dast/tools/session_tools.py`,
  `idor_scan_tools.py`)** — `save_login_session`, `list_login_sessions` and `activate_login_profile`
  persist, list and activate authenticated sessions as named sessions and profiles (results carry
  counts, never cookie values or passwords); `run_multiuser_idor` runs the cross-session IDOR agent
  on one endpoint and requires two or more named sessions.
- **`extract_response` tool (`dast/tools/extract_tools.py`)** — evaluates a dependency-free JSON
  path or a regex over the FULL captured response body server-side (the turn transcript only shows a
  preview), returning paginated matched values that always fit the observation; a trimmed body now
  emits a hint naming the tool so the model reads large arrays/fields instead of giving up.
- **`upload_to_presigned_url` tool (`dast/tools/upload_tools.py`)** — PUTs raw bytes to a presigned
  upload URL observed in an in-scope response, attaching no cookie/CSRF/Bearer (the URL is
  signature-authed). An SSRF guard permits the PUT only when the exact host+path (or a specific
  in-scope `source_entry_id` whose stored response is read server-side) was seen in scope, so the
  model never has to copy the long signed URL.
- **`token_inventory` tool + context brief block (`dast/session/token_inventory.py`,
  `dast/tools/token_inventory_tools.py`, `GET /api/token-inventory`)** — an on-demand, redacted
  inventory of every live credential for a host (session cookies, per-sub-app JWT bearers, custom
  headers, query tokens) built from proxy history: type, where seen, allowlisted non-secret JWT
  claims, freshness, and a non-reversible fingerprint — never a token or cookie value.
- **`dispatch_agents` tool and `ScanOutcome` (`dast/tools/scan_tools.py`,
  `dast/ai/coordinator.py`)** — the copilot can run an exact set of agents on one observed endpoint,
  bypassing the planner. The coordinator returns a structured outcome (findings, observations,
  agents run, suggested follow-ups, blockers, needs) that the autonomous driver acts on:
  re-authenticate on `auth-refresh`, dispatch the follow-ups, surface blockers. The auth-wall check
  also runs on requests with no parameters.
- **code lookup tools (`dast/tools/code_tools.py`)** — `code_search`, `code_file`, `code_list` and
  `code_lookup_path` expose the loaded source of the code-analysis subsystem to the copilot and MCP
  clients, read-only.
- **app knowledge store (`dast/app_knowledge/store.py`, `dast/tools/app_knowledge_tools.py`)** —
  per-host markdown notes under `~/.dast-ai/app_knowledge/` are injected, fenced as untrusted, into
  the copilot's context; `record_app_knowledge` appends a learned fact and `get_app_token` resolves
  a sub-app Bearer from the app's session endpoint, returning the decoded account id and entitlement
  flags but never the token.
- **placeholder guard (`dast/utils/placeholders.py`)** — `send_request` and the login tools refuse a
  model stand-in such as `<UNKNOWN>` or `<jwt>` in a URL, header, body or credential before anything
  is sent; real payloads like `<script>` are not matched.
- **Findings linked to real traffic (`dast/tools/record_finding_tools.py`, `dast/proxy/ui/js/`)** —
  `record_finding` takes `evidence_entry_ids` and per-step `entry_id` and links the proxy-history
  entries that prove the finding instead of a synthetic request; `send_request` returns the entry id
  it created. The finding card loads the real request and response in a Request | Response viewer
  and evidence-chain steps are clickable. Scanner and import findings keep their stored raw pair.
- **BFLA and business-logic classification (`dast/tools/record_finding_tools.py`,
  `dast/vuln_knowledge/`)** — access-control findings are no longer all IDOR: function-level bypass
  (BFLA, CWE-862) is separated from object-level IDOR (CWE-639) in the taxonomy, copilot guidance
  and classifiers, and a business-logic / data-integrity class (CWE-345/284/602) covers flaws that
  are neither. The hints never block or change a recorded finding.
- **Validator audit trail (`dast/ai/validator_audit.py`)** — every candidate the validator rejected,
  held for review or failed on is kept (last 500) with a category taken from the deterministic
  judge, not from LLM text. `GET /api/ai/validator-verdicts` (host, attack type and verdict filters)
  and the Coverage section of the AI panel show them. Verdicts are unchanged.
- **Proof-ladder levels from agents (`dast/ai/agent_base.py`, `dast/report/poc.py`)** —
  `AgentFinding.proof_level` / `proof_step` are set by the cmdi (output, shell error, time scaling),
  deserialization URLDNS and LFI canary oracles and used by the POE score. Deterministic
  cross-session IDOR findings list which of the other identity's fields came back, values masked.
- **interactsh collaborator backend (`dast/scanners/interactsh_collaborator.py`, `oob_backend.py`)**
  — blind oracles (SSRF, cmdi OOB, deserialization URLDNS, blind XXE/XSS) can use an interactsh
  server instead of the built-in listener, which a remote target usually cannot reach. Opt-in in
  scan settings (`oob_backend`, `interactsh_server_url`, `interactsh_token`); DNS-only callbacks are
  attributed per token, and a failed registration falls back to the local listener.
- **Blind command injection over OOB (`dast/agents/cmdi_agent.py`)** — with a collaborator, each
  parameter gets a fixed set of curl, wget and nslookup templates carrying a per-probe token; an
  HTTP callback (or a DNS callback for an nslookup payload) is a critical CWE-78 finding. A DNS-only
  hit for an HTTP payload is medium and left to the validator, and the time-based phase still runs.
- **Deterministic mass-assignment proof (`dast/agents/business_logic_agent.py`)** — an injected JSON
  field the client never sent is confirmed (CWE-915) only when the server keeps the value: the agent
  re-reads the resource and confirms on persistence; echoed but not persisted is held for review.
  Only exact privilege names (`admin`, `role`, `permissions`, `owner`, `plan`, ...) qualify;
  everything else goes to the LLM evaluator as before.
- **MFA: TOTP acceptance window check (`dast/agents/mfa_agent.py`)** — with the host's TOTP seed
  configured, an invalid control code must be rejected and the code from 150 s ago is then
  submitted; acceptance is a CWE-1390 finding.
- **LFI `/proc/self/status` canary (`dast/payloads/lfi.yaml`)** — a `canaries` payload group proven
  by `TracerPid:` for hosts that filter `/etc/passwd`.
- **SSRF cloud-metadata confirmation by structure (`dast/agents/ssrf_agent.py`)** — an internal
  response bypasses the validator only when it has the shape of a real metadata document (AWS IAM
  credentials or identity document, Azure instance metadata, AWS/GCP/Alibaba index listings) that
  the baseline lacks.
- **race-condition and host-header agents (`race_condition_agent.py`, `host_header_agent.py`)** —
  `race_condition` replays the captured request 5 times concurrently and confirms only when two or
  more success bodies stay distinct after volatile values are normalised; ambiguous divergence needs
  an LLM verdict. `host_header` overrides Host / X-Forwarded-Host and confirms on an out-of-band
  callback (high); reflection in `Location` or absolute URLs goes to the validator.
- **password-reset agent (`dast/agents/password_reset_agent.py`)** — deterministic checks on
  reset/change endpoints: invalid token, empty token, token removed, and a token replayed with a
  different email. A passive rule (`passive_rules/auth_flow.yaml`) marks such endpoints.
- **Header OOB Scanner plugin (`dast/plugins/header_oob_scanner.py`,
  `dast/scanners/oob_correlator.py`)** — for each in-scope entry queued for scanning, one probe puts
  a unique out-of-band hostname in every header of `dast/payloads/oob_headers.yaml` (never Host). An
  HTTP callback is reported as blind SSRF via that header (high), a DNS-only callback as out-of-band
  DNS resolution (medium), and a value reflected in the probe response is held for review. No AI;
  callbacks also show in the Interactions tab.
- **passive plugins: OAuth flow analyzer, WebSocket observer, JS secret scanner (`dast/plugins/`)**
  — implicit grant, missing `state`, code flow without PKCE, client credentials in the query string
  and an unrelated `redirect_uri`; WebSocket handshakes accepted with a cross-origin `Origin`;
  provider keys and high-entropy values near key-like assignments in JS bundles (evidence shows the
  first 8 characters only).
- **passive rule: endpoint accessible without authentication
  (`passive_rules/auth/unauthenticated_endpoint.yaml`)** — a 200/204 answer to a request with no
  cookie, Authorization or API-key header, outside known public paths; one per host.
- **passive rule: CDN signed cookies (`dast/passive_rules/cookies/cdn_signed_cookie_scope.yaml`)** —
  flags CloudFront signed cookies issued in a response as a lead (once per host) and sends it to AI
  validation to judge whether the signed resource scope is too broad; the policy and signature
  values are left out of the evidence.
- **injection points: path segments, headers and cookies (`dast/proxy/check_target_adapter.py`)** —
  value-like URL path segments (numeric IDs, UUID/hex identifiers, tokens containing a digit),
  attacker-influenced request headers (an allowlist plus custom `X-*`) and non-session cookies are
  fuzzed as parameters with locations `path`, `header` and `cookie`. The SQLi canary covers path
  parameters, and SQLite / SQLAlchemy errors were added to the SQLi error signatures.
- **taint markers for stored and second-order flows (`dast/scanners/taint.py`,
  `dast/plugins/taint_correlator.py`)** — before an endpoint is attacked, one unique benign marker
  is sent in each of its entry points; a passive plugin reports a finding when a marker shows up in
  the response of a different endpoint, naming the parameter it was injected through.
- **SQLi proof of impact (`dast/agents/sqli_exploit.py`)** — after a confirmed injection the agent
  runs a bounded, read-only extraction of the DBMS version, current database and current user
  (error-based for MySQL/PostgreSQL/MSSQL/Oracle, UNION-based for SQLite/MySQL/PostgreSQL) and
  attaches the values to the finding as `extracted_data`, with the extracting request as proof.
- **Rotating CSRF tokens in probes (`dast/agents/probe_common.py`, `active_checks.py`)** — when an
  endpoint carries a CSRF parameter, each probe re-reads the source page and substitutes the fresh
  token; a token that reads the same twice is treated as static.
- **Control cookies (`dast/scanners/control_cookies.py`)** — a cookie whose invalid values are all
  answered with a 3xx that re-sets it is app state, not input: after two such payloads the (host,
  cookie) pair is no longer fuzzed by agents, canaries or active checks.
- **DB-dialect payload exclusion (`dast/agents/db_dialect.py`, `payload_filter.py`)** — when the
  backend is fingerprinted as a single known database, SQLi payloads of other dialects are dropped
  (no `WAITFOR DELAY` or `pg_sleep` at a MySQL target); ambiguous hints strip nothing.
- **gateway AI provider (`dast/ai/gateway_auth.py`, `dast/ai/providers.py`)** —
  `AI_PROVIDER=gateway` sends Anthropic Messages API calls to the URL in `GATEWAY_BASE_URL`,
  authenticated with the OAuth token of the local Claude Code CLI session (macOS Keychain) or
  `GATEWAY_JWT`; it takes no API key. The dashboard picks its model from the gateway's model list.
- **GLM (Zhipu AI) provider (`dast/ai/providers.py`, `dast/config.py`)** — `AI_PROVIDER=glm` reuses
  the OpenAI translator with `GLM_API_KEY` / `GLM_BASE_URL` (international endpoint by default, the
  mainland one is a preset in AI Settings). GLM hosts are treated as managed cloud: a key is
  required and structured output uses function calling. The default model is the highest plain
  `glm-x.y` id in the live catalogue.
- **Local model provider in AI Settings (`dast/proxy/ui/`, `status_routes.py`)** — a "Local model
  (Ollama / LM Studio / vLLM)" choice with server presets, live server status, a picker of the
  installed chat models and a LOCAL pill on the AI badge (`ai_local` in `/api/status`). A public
  OpenAI URL is refused there.
- **local-server tuning (`dast/ai/providers.py`, `bedrock_client.py`)** — against a non-public
  OpenAI-compatible host, structured output uses `response_format` json_schema with a fallback to a
  forced tool call (`OPENAI_STRUCTURED_OUTPUT`), calls are serialised (`AI_MAX_CONCURRENCY`), the
  read timeout is 180 s and the adaptive scan budget is multiplied by 4. A tool call the model wrote
  as text is unwrapped into the decision.
- **model tier fallback chains (`dast/config.py`, `bedrock_client.py`)** — `AI_FAST_MODEL` /
  `AI_VALIDATION_MODEL` set the tiers per install, `AI_FAST_MODELS` / `AI_VALIDATION_MODELS` give a
  comma-separated chain tried in order on a provider error, throttle, timeout or refusal, and
  `COPILOT_MODEL_TIER` picks the copilot's tier. A safety-classifier refusal raises
  `AiContentBlockedError`, moves to the next model, and is reported as `safety_blocked` only when
  the whole chain refuses.
- **Provider failover (`dast/ai/provider_health.py`, `dast/ai/bedrock_client.py`)** — each call
  walks `ai_failover_chain` (`AI_FAILOVER_CHAIN`), pushing cooling-down providers back; failures get
  an exponential cooldown and the provider that answers is promoted. A Bedrock ARN model id is
  replaced by the new provider's default after a switch, content-policy blocks never fail over, and
  `/api/ai/availability` reports the serving provider.
- **Per-profile model downgrade on refusal (`dast/profiles/models.py`,
  `dast/ai/copilot/session.py`)** — an opt-in profile setting, honoured only under `--authorized`,
  retries a copilot decision once with a configured fallback model when the gateway safety
  classifier refuses or the decision fails. Refused (provider, model) pairs are remembered and tried
  last.
- **Per-run LLM call budget (`dast/ai/bedrock_client.py`, `purpose_gate.py`)** — scan setting
  `llm_call_budget` caps provider calls per autonomous run (cache hits are free); once spent, each
  step falls back to its deterministic path. Each autonomous run starts a fresh count. Set next to
  the noise profile in the dashboard.
- **LLM refusal-rate alert (`dast/ai/llm_recorder.py`)** — after 10 provider calls, a purpose
  refused more than 20 % of the time logs one warning and one dashboard event; the usage snapshot
  carries per-purpose refusal counts.
- **opt-in LLM response cache (`dast/ai/response_cache.py`)** — a "Cache AI responses" checkbox in
  scan config (`ai_response_cache`, off by default) memoises `temperature=0` `invoke_json` calls
  keyed on provider, model, prompts, schema and `max_tokens` in a 1024-entry LRU. Calls with another
  or no temperature are never cached, and turning it off clears it.
- **copilot: `browser_fetch` tool and headed agent browser (`dast/tools/browser_tools.py`,
  `dast/browser/agent_browser.py`)** — `browser_fetch` sends a scope-gated request with the browser
  context's cookies (cross-origin, no CORS), adds `X-CSRF-Token` / `X-Requested-With` and the app's
  own Bearer captured by the proxy, and drops auth headers the model pasted. The agent browser is
  visible unless `BROWSER_HEADLESS=true`; on an MFA prompt a headed login waits up to 2 minutes for
  the operator to complete it. `no_csrf` strips the auto-injected CSRF headers while keeping cookie
  auth, to test whether CSRF protection relies only on SameSite.
- **copilot: session auth is attached by the tools, and recovered on expiry
  (`dast/ai/copilot/session.py`, `dast/tools/http_tools.py`)** — `send_request` and the engine
  inject the active session's cookies, the CSRF header mirrored from the CSRF cookie,
  `X-Requested-With` and a Bearer captured by the proxy, selected per sub-app; a Cookie or CSRF
  header pasted by the model is stripped. On a 401 or a redirect to login the copilot refreshes the
  session itself, up to a full re-login through the cascade (60 s cooldown), and re-runs the request
  once instead of pausing for the operator.
- **copilot: profile-bound runs log in at start (`copilot_service.py`)** — a run started with a
  login profile that has credentials but no captured session logs in through the cascade before the
  first turn, keeps the credentials for re-login on expiry, and tells the model it is already
  authenticated; the model never sees the password.
- **copilot: per-dimension coverage and cross-tenant gate (`copilot_service.py`, `scan_worker.py`)**
  — the attack types a scan attempted are stored on the entry (`scanned_attack_types`, also when the
  scan is cancelled) and mapped to injection, access control, cross-tenant, business logic, LLM
  injection and CSRF. The gaps are listed every turn, and with two or more named sessions `complete`
  is refused while a scanned endpoint has not been replayed cross-tenant.
- **copilot: evidence router (`dast/ai/evidence_router.py`)** — maps observed signals to ranked
  tool/attack recommendations and an avoid list (numeric or UUID ids → sqli + idor, AI endpoints →
  llm_injection, GraphQL endpoint → sweep; confirmed, ineffective or already-tested types dropped).
  The list is rendered into the prompt each turn and the unambiguous ones run automatically.
  `run_scan` takes an optional `attack_types` focus.
- **copilot: targets come from in-scope traffic, identity providers go last (`copilot_service.py`,
  `session_store.py`)** — grounding and automatic tests cover every in-scope host seen in captured
  traffic, not only the focus host. Hosts that look like an identity provider (sso, login, oauth,
  okta, keycloak, ...) are skipped by auto-scan, `scan_surface` and the automatic tests until a
  final phase, so probing them cannot end the shared session mid-run. A tool call to a host outside
  the run's focus hosts takes the operator approve-pause even when the scope preset allows it.
- **copilot: run guards (`copilot_service.py`, `session.py`)** — soft escalations (asking permission
  for a safe in-scope step) are answered with an automatic nudge, up to 3 per no-progress streak,
  instead of a pause; a call that keeps repeating with the same tool, method, URL and body (headers
  ignored) ends the turn as `stuck_loop`, and 3 such turns end the run; two turns in a row with 5 or
  more new in-scope requests and no 2xx stop the run after one re-login attempt.
- **copilot: scanner hand-offs (`copilot_service.py`, `dast/ai/copilot/context_brief.py`)** — an
  attack type the coordinator suppresses after repeated WAF blocks is handed to a copilot session
  (once per host and type), and each app-context hypothesis has an "Explore in Copilot" action
  (`POST /api/copilot/explore-hypothesis`) in place of the blind "Test Now" scan. Turns carry a
  per-host brief built from the app profile and session intelligence, fenced as untrusted data.
- **Copilot wrap-up salvage pass (`dast/ai/copilot/wrapup.py`)** — a turn ended by the supervisor
  (loop watchdog, failure breaker, tool-call ceiling) used to discard anything the model had proven
  but not yet recorded. A bounded salvage exchange (≤3 fast-tier LLM steps) now runs before the
  ending lands, able only to call `record_finding` through the same gates as the live loop.
  Fail-open: any error leaves the reply exactly as it would have been.
- **Copilot session keep-alive (`dast/proxy/api/copilot_service.py`, `copilot/session.py`)** — while
  the model is deciding, the focus host is pinged every 120 s so short sliding-window sessions do
  not expire before the next tool call.
- **Copilot session cleanup (`dast/proxy/api/copilot_service.py`)** — a background reaper closes
  session browsers idle for more than 10 minutes, a session ending stuck or in error closes its
  browser, and `DELETE /api/copilot/session/{sid}` removes a session.
- **Shared cookie-jar reset (`POST /api/session/cookies/reset`)** — clears a corrupted shared or
  named cookie jar without restarting the proxy. `activate_login_profile` no longer writes into the
  shared jar, so switching profiles on one domain stops overwriting the first profile's cookies.
- **Product-group site identity for learned stores (`dast/session/site_map.py`)** — a local,
  gitignored `sites.json` maps a site id to its domains/subdomains; `app_knowledge`,
  `login_journal`, `transport_capability`, activation recipes and sub-app resolution all key off the
  site id, so a product's sibling hosts (admin console, SSO host, API hosts) share one set of
  learnings while unmapped hosts keep per-host behaviour. Reads fall back to the legacy per-host
  file, so existing data still serves; with no config nothing changes.
- **coordinator: follow-up pass after a confirmed finding (`coordinator_replan` scan-config flag,
  off by default)** — the attack types implied by this pass's confirmed findings (sqli → ssti/cmdi,
  idor → auth_bypass, lfi → ssrf) run once more on the same target, within the same budget.
- **Per-agent cost telemetry (`dast/ai/coordinator.py`)** — each agent logs elapsed time, probes
  sent and findings when it finishes, and the scan log names the agents the endpoint budget cut off.
- **Repeater live-session cookie mode (`dast/proxy/api/repeater_routes.py`)** — an opt-in
  `live_session` body param replaces the Cookie header with the freshest one that actually transited
  the proxy for the host (domain/sibling-subdomain aware), so replays against short-lived-session
  targets no longer fail on stale named-session cookies. Off by default; the named-session and
  hand-pasted paths are unchanged.
- **Repeater: `session_name` (`repeater_routes.py`)** — `/api/repeater/send` can inject a named
  session's cookies and CSRF headers.
- **Browse session control (`POST /api/browse/navigate`, `POST /api/browse/refresh`)** — navigate or
  reload the active Browse session, or a named browser session with `name`.
- **scope from scan config; scope hosts in the copilot context (`settings_routes.py`,
  `context_brief.py`)** — `POST /api/scan-config` accepts `target_hosts` and adds an include scope
  rule per host; every copilot turn lists the in-scope hosts.
- **Dashboard: resizable/reorderable history columns, dismissible pause banner, query-string PATH
  column (`dast/proxy/ui/js/10-state-core.js`, `92-copilot.js`)** — HTTP-history column widths and
  order are drag-adjustable and persisted in localStorage; the copilot pause banner is dismissible
  per pause (re-shown on the next pause); the PATH column shows the query string so `/?search=…` is
  no longer rendered as just `/`; and the copilot Tool-activity panels keep their open state across
  live re-renders.
- **Dashboard: copilot starter prompts + consolidated Settings tab (`dast/proxy/ui/index.html`,
  `dast/proxy/ui/js/92-copilot.js`)** — clickable starter-prompt cards (including a full-pentest
  group) prefill the composer without auto-sending, substituting the real profile slug when exactly
  one live profile exists; AI/model/scan-engine config and scope/match-replace/presets/setup are
  consolidated into one top-level Settings tab (pure DOM relocation, ids/handlers/endpoints
  preserved).
- **dashboard: keyboard navigation and ARIA (`dast/proxy/ui/js/97-accessibility.js`)** — tab bars
  have tablist roles with arrow / Home / End navigation, history rows and host items can be focused
  and activated with Enter / Space, Escape closes modals, the confirm dialog traps focus, and a
  visible focus ring replaces `outline:none`.
- **dashboard: first-run guide (`dast/proxy/ui/js/98-onboarding.js`)** — a short welcome explains
  the proxy setup steps on first run (remembered in `localStorage`), links to the proxy settings,
  and can be reopened from a "?" button in the top bar.
- **Interactions: finding created on callback (`dast/proxy/api/interactions_routes.py`)** — when a
  DNS/HTTP callback arrives for a session created with an origin URL (`oob_generate` takes
  `origin_url` / `origin_method` / `origin_param`), a finding is recorded once, so a callback that
  arrives after the poll timed out is not lost.
- **GraphQL: schema harvested from captured introspection
  (`dast/plugins/graphql_introspection.py`)** — when a proxied exchange is itself a successful
  introspection query, its schema is stored for the Schema Explorer without sending anything; an
  existing introspected schema is not overwritten.
- **`make kill` (`scripts/kill.py`)** — stops running proxy and dashboard processes by pattern and
  port on macOS, Linux and Windows.
- **secret-scan guardrails (`.pre-commit-config.yaml`, `scripts/check_no_internal_data.py`)** —
  `make install` installs pre-commit and pre-push hooks (gitleaks, trufflehog and a repo-specific
  guard against secrets, cloud account identifiers and `.env` files), and `make secrets-scan` runs
  the scanners over the full history and the guard over tracked files.
- **live detection benchmark (`tests/live/vuln_bench.py`)** — an opt-in harness that drives a
  ground-truth spec (`tests/live/ground_truth/`) through a running proxy against a live vulnerable
  app and reports recall and precision per attack class; not collected by `pytest`.
- **XSS payloads (`dast/payloads/xss.yaml`)** — three sanitizer-bypass payloads in the `bypass`
  group: DOM nesting, null-byte prefix, and encoded null byte with `details` / `ontoggle`.
- **automatic login: SSO buttons and staged forms (`dast/session/auth_agent.py`)** — `--auth-url`
  logins click a sign-in / SSO entry control when the page has no username field and advance email →
  Continue → password forms. The cookies from that login are also imported into the proxy cookie
  jar, so the crawler and the copilot start authenticated.

### Changed
- **docs: rewritten and split** — `README.md` is now a short entry page; new
  `docs/INSTALL.md`, `docs/AI.md`, `docs/USAGE.md`, `docs/CONFIG.md`,
  `docs/TROUBLESHOOTING.md` and `docs/REFERENCE.md`. `docs/LOCAL_MODELS.md` moved into
  `docs/AI.md`; `docs/ROADMAP.md` is a short list of planned work. `.env.example` lists only
  variables the code reads (the unused scan, attack and output settings are gone) and sets
  `BROWSER_HEADLESS=false`, the behaviour when it is unset. `make doctor` knows the
  `ollama` provider and the generic `AI_BASE_URL` / `AI_API_KEY`, and accepts `GATEWAY_JWT`
  from `.env`. `tests/unit/test_docs_consistency.py` checks links, make targets, variables,
  CLI commands and the agent list against the code.
- **Makefile: `install`/`setup` are built from the new `deps browsers env imports hooks`
  steps** (same result). A new `.venv` is created with Python 3.12 like CI (`PY_VERSION`), so a
  fresh machine no longer picks a Python too new for prebuilt wheels. `AUTH_URL`, `USERNAME`
  and `PASSWORD` are only read from the make command line, never from the environment, and are
  passed to the shell so the echoed command does not show them.
- **mutator & SSRF performance (`mutator.py`, `ssrf_agent.py`)** — `next_payload()` now
  short-circuits immediately when `purpose_gate.is_enabled("mutator")` is `False` (zero
  prompt building, zero warning spam). `SsrfAgent` now gates mutator calls to real WAF blocks,
  short-circuits on confirmed `bypass_validation=True` hits, and consolidates OOB polling to a
  single 1.5s settle wait per parameter instead of sleeping after every probe.
- **purpose gate completeness (`purpose_gate.py`)** — classified all 38 literal `purpose="..."`
  call sites across `dast/` into scan-pipeline switches (`_FLAG_PURPOSES`) vs interactive
  `NON_SCAN_PURPOSES`, enforced by an AST drift test in `test_ai_feature_toggles.py`.
- **findings held for review when the validator cannot run (`dast/ai/red_team.py`,
  `dast/ai/coordinator.py`)** — when the red-team LLM validator was unavailable or failed, a finding
  whose pattern confidence cleared the threshold was auto-confirmed. It is now returned with
  `needs_review` and `confirmed: false` (badge "Needs review", `validated_by: ["unvalidated"]`);
  findings below the threshold are still dropped, and a later confirmed duplicate replaces the held
  one.
- **Findings tab (`dast/proxy/ui/`)** — the consolidated findings view moved from Proxy > Issues to
  a top-level Findings tab with a severity-coloured count badge, a text filter (title, host, path,
  parameter) and a severity filter. A finding recorded with `steps` shows its request chain as a
  numbered table, and "Validate with AI" is hidden on confirmed or dismissed findings.
- **scan concurrency and budgets (`dast/proxy/workers/scan_worker.py`, `dast/ai/coordinator.py`,
  `dast/scanners/active_checks.py`)** — default `probe_concurrency` is 4 (was 3) and is a
  per-endpoint budget: the global pool is `probe_concurrency × workers` instead of
  `max(probe_concurrency, workers)`. Endpoint scans are serialized per host
  (`host_scan_concurrency`, default 1, in `/api/scan-config`) and a per-host limiter lowers
  concurrency when round-trips inflate. The default per-endpoint budget ceiling is 150 s (was 90 s,
  45 s for simple GETs), and 120 s (was 45 s) when every attack type was ineffective on the host.
- **CSRF always runs on state-changing endpoints (`dast/ai/coordinator.py`)** — `csrf` is added to
  the selected agents for POST / PUT / PATCH / DELETE candidates even when the planner omits it,
  except when a scan is restricted to an explicit set of attack types.
- **local OpenAI-compatible servers need no API key (`dast/ai/providers.py`)** — the `openai`
  provider requires a key only for `api.openai.com`; any other base URL is reported ready and called
  with a placeholder bearer token.
- **GraphQL introspection goes through the proxy (`dast/plugins/graphql_introspection.py`)** —
  Schema Explorer and `graphql_introspect` requests traverse the proxy and are recorded in history;
  they were sent directly before.
- **`--auth-url` host is added to the proxy scope (`dast/proxy/runner.py`)** — at startup the host
  of `--auth-url` gets an include rule when it is not already in scope. Before, its traffic was
  recorded as out of scope and its findings were left out of the findings view and report.
- **dashboard layout (`dast/proxy/ui/`)** — top-level tabs are grouped into Triage, Capture, Analyze
  and Tools with icons; the tab bar and top bar scroll horizontally and the three-pane workspace
  narrows at 1200 / 980 / 760 px instead of clipping; severity colours use one token set; native
  `alert()` / `confirm()` dialogs are replaced by toasts and the themed confirm dialog.
- **dashboard usability (`dast/proxy/ui/`)** — Site map table columns sort on click; the proxy
  settings page has a sticky section nav with a badge counting active match & replace rules; the
  Decoder groups transforms by codec, shows character counts and has "Use as input" to chain them.
- **request/response detail pane (`dast/proxy/ui/js/61-detail-pane.js`)** — each side has its own
  Pretty | Raw toggle (Pretty by default) with collapsible Headers, Cookies, Query and Body
  sections; findings moved to a badge, a stale entry shows a message instead of an error, and
  GraphQL mode no longer hides the Response pane.
- **dashboard assets are served `no-cache` with versioned URLs (`dashboard_server.py`)** — a UI
  upgrade is no longer half-applied from the browser cache.
- **"Scan Budget per Endpoint" is the ceiling for every scan (`coordinator.py`)** — it applied only
  to imported entries; the adaptive budget is now capped by it for all scans.
- **active probes carry a fresh CSRF token (`dast/proxy/auth_headers.py`,
  `check_target_adapter.py`)** — on POST/PUT/PATCH/DELETE the scan refreshes `X-CSRF-Token` from the
  live cookie jar and sets `X-Requested-With`; captured headers were replayed as-is, so
  CSRF-protected apps answered 403 to every state-changing probe. Cross-session IDOR replays use the
  replayed identity's own token, and borrowed auth headers include both.
- **Repeater response bodies are kept up to 500 KB** (was 50 KB).
- **Interactions tab: raw callback data (`interactions_routes.py`)** — a callback keeps up to 8000
  characters of valid JSON with large request/response fields trimmed individually (was the first
  500 characters), so the raw panel can format it.
- **Overview findings (`proxy_routes.py`, UI)** — a row opens the finding card instead of the
  history entry. The JWT tester reports each finding once per host and attaches the probe request as
  evidence.
- **Findings deduplication (`dast/tools/findings_tools.py`, `api/proxy_routes.py`)** — findings
  collapse across history entries. When CWE and parameter are known the key is (host, attack type,
  CWE, parameter, endpoint template), so differently worded copies of one issue merge; otherwise the
  exact title is kept. Passive findings stay one per host. The representative is the confirmed or
  highest-severity copy, and `/api/overview` uses the same key as the tools.
- **Attack-type suppression is narrower (`dast/ai/session_intelligence.py`, `coordinator.py`)** — a
  type is suppressed on a host only after it fails on several distinct paths, only for the
  parameters it failed on, and only by agents that actually sent probes (a self-gated agent is no
  evidence). A suppressed type is re-tested on one endpoint in every four where it was skipped (at
  most twice); a confirmation clears the suppression.
- **Planner sees every parameter (`dast/ai/coordinator.py`)** — the planner prompt listed only the
  first 10 parameters; it now lists all of them within a character budget (name=value, then bare
  names, then an exact count of the rest).
- **Dispatch signals (`dast/ai/coordinator.py`, `probe_classifier.py`, `open_redirect_agent.py`)** —
  a boolean SQLi canary (two independent true/false pairs) gives blind JSON endpoints a signal; an
  interpreter error already in the original response promotes its class instead of being ignored;
  divergent probe-diff signatures are classified without the LLM when the evidence is clear;
  open-redirect probes add canaries that embed the parameter's allowed URL to pass
  `includes()`-style allowlists. Without the LLM planner the canaries are skipped.
- **`scan`, `browse`, `attack` and `verify` marked legacy (`dast/cli.py`)** — the standalone
  pipeline is labelled as not kept in step with the proxy pipeline in the CLI help.
- **CodeQL also runs on `develop` (`.github/workflows/codeql.yml`,
  `.github/codeql/codeql-config.yml`)** — pushes and pull requests to `develop` are analysed, not
  only `main`; `tests/` and `scripts/lint_ui.js` are left out of the analysis.
- **`POST /api/code/validate-hypothesis` rejects a `path` over 2048 characters
  (`dast/proxy/api/code_routes.py`)** — answers 400 before the path reaches the route-template
  matching.

### Fixed
- **Makefile `.env` reading** — `AWS_PROFILE` is read with a quote/CR/comment-safe parser
  instead of `grep | cut` (which cut values at `=` and kept quotes); `.env` is never included.
  `secrets-scan` passes file names NUL-separated (`xargs -0`).
- **`make kill` no longer kills unrelated mitmproxy processes (`scripts/kill.py`)** — the
  `mitmproxy`/`mitmdump` patterns were dropped; the proxy is built in and mitmproxy is not a
  dependency.
- **model tiers: `AI_FAST_MODEL` / `AI_VALIDATION_MODEL` honoured in proxy mode
  (`dast/proxy/api/context.py`)** — the dashboard context seeded the runtime tier override
  from the HAIKU / OPUS tier defaults, which shadowed the explicit variables. It now seeds
  from the explicit value when set. Unchanged: the `AI_*_MODELS` chains still win, a
  dashboard change still wins over both, and setups with only the tier defaults behave as before.
- **config: `.env` now applies to the variables read from the process environment
  (`dast/config.py`)** — `GATEWAY_JWT`, `GATEWAY_KEYCHAIN_SERVICE`, `BROWSER_HEADLESS`,
  `DAST_PROFILES_KEY`, `DAST_TRAFFIC_DB`, `DAST_SCHEDULER`, `DAST_PROBE_DELAY_MS`,
  `DAST_SSO_DOMAINS` and `DAST_TEST_ACCOUNT_SUFFIXES` were ignored unless exported in the
  shell. Only these names are copied from `.env`; the shell always wins, and
  `DAST_DISABLE_DOTENV=1` turns it off. No other `.env` entry (API keys, AWS credentials)
  is exported. Behaviour change: a `.env` copied from the 0.8.1 `.env.example` has
  `BROWSER_HEADLESS=true`, so the agent browser now starts headless there; set it to
  `false` (or remove it) to keep the window visible.
- **DVWA timeout false negatives (`file_read_agent.py`, `xss_agent.py`, `sqli_agent.py`,
  `coordinator.py`)** — `FileReadAgent` and `XssAgent` now return immediately once a
  deterministic `bypass_validation=True` finding is confirmed instead of timing out while
  sweeping secondary cookies/headers; anchored boolean SQLi pairs now also preserve the
  captured `clean_value` prefix (`<val>' AND 1=1-- -` / `<val>' AND 1=2-- -`) for
  quoted-identifier queries (`WHERE id = '$id'`).
- **boolean SQLi stability vs concurrent session banners (`sqli_agent.py`)** — anchored boolean
  reproduction now inverts probe order (`false` immediately after `false`, then `true`) and
  verifies an independent condition (`2=2` vs `2=3`), eliminating session-flash false
  positives; status-code differentials (e.g. `200` vs `404`) validate status stability across
  all passes without being discarded by transient body-length banners.
- **deterministic FP hardening (`csrf_agent.py`, `nosql_agent.py`, `passive_scanner.py`,
  `red_team.py`, `coordinator.py`)** — CSRF Check 4 restricted to `POST` with `Authorization`
  stripped, simple-request `Content-Type` downgrade, and real `SameSite` propagation from
  `SessionStore`; NoSQL error regex split into deterministic vs soft errors and affected-count
  oracle restricted to operator payloads; `unauthenticated_endpoint.yaml` defaults to
  `confirmed: false` until AI-validated; `Coordinator._validate` always runs deterministic
  Stage-1 FP filtering even when `llm_validator=False`; open-redirect HTTP 200 canary requires
  meta-refresh or JS location sink.
- **browser: `browser_navigate` now carries fresh session cookies** — `navigate()` was missing
  the `ensure_fresh_cookies()` call that `browser_fetch` already had, so the Playwright context
  used stale (or cleared) cookies after login. The copilot could fetch authenticated data via
  `browser_fetch`/`send_request` but `browser_navigate` and `crawl` landed on `/app/login`.
  Adding the same jar-resync that `browser_fetch` uses fixes browser-driven SPA exploration.
- **autonomous: abort run on profile login failure** — `_ensure_profile_login` now returns
  a boolean and the autonomous driver aborts immediately when login fails, instead of
  running the entire 300-tool-call budget unauthenticated against 401/403 walls.
- **login journal: `flush_host` utility** — programmatic way to delete a poisoned login
  journal for a host (previously required manual file deletion).
- **jwt_tester: test forged tokens through the live browser on origin-gated endpoints** — the JWT
  tester replayed via `httpx`, which can't carry the browser's Origin/Referer, so origin-gated
  endpoints returned an artificial 401 and JWT auth-testing was blind there. The copilot now
  publishes its live `AgentBrowser` on `SessionStore.active_browser` (cleared identity-checked on
  teardown) so the session-agnostic plugin can reach it; `browser_fetch` gained a `no_attach` mode
  (send the caller's exact headers, no auth strip/injection, routed in-page for Origin/Referer) so a
  FORGED token is what's actually tested; and `jwt_tester` falls back to the browser when an
  Authorization-header JWT baselines 401/403, using a no-Bearer oracle to rule out cookie-auth
  endpoints before trusting a result.
- **copilot: truncation-placeholder URL no longer dead-ends a run** — when the model ran out of
  output budget mid tool-call and stubbed its URL with a placeholder (e.g. `https://<UNKNOWN>/graphql`,
  typically after inlining a large GraphQL body + pasted auth headers), the live scope gate
  (`CopilotSession._scope_gate`) treated it as a real out-of-scope host and raised an operator
  approve-pause that halted the autonomous run. It now detects the placeholder (`_is_placeholder_url`)
  before any pause and returns a corrective, self-correctable observation telling the model to
  re-issue with the complete absolute URL (and to keep large bodies in `variables` / drop pasted
  auth headers). Live navigate/fetch/send URLs are not silently backfilled — the model must re-issue
  the URL it intended.
- **copilot: loop watchdog now auto-pivots once before killing a turn** — when a normalized tool
  call looped with no progress (or hit the repeat cap), the watchdog immediately forced a
  `stuck_loop` turn-kill, which repeatedly ended autonomous runs the agent could have salvaged.
  The first trip for a given intent now records a strong corrective "PIVOT NOW — change
  tool/endpoint/approach" observation and lets the turn continue (counters reset); only a persistent
  loop that trips again (already nudged) is hard-stopped. The absolute repeat cap still terminates
  genuine runaways. (`CopilotSession` loop watchdog + new `_pivot_nudged` state.)
- **AI: Bedrock model ARN sent to non-Bedrock providers (`dast/ai/bedrock_client.py`)** — the fast
  and validation tier defaults are Bedrock ARNs and were used under `anthropic` / `openai`, so those
  calls failed with HTTP 400 and findings were dropped at validation. Model resolution replaces an
  ARN with a default from the provider's model list (preferring Sonnet) and stops with a clear error
  when none resolves; the status badge shows the model actually used, and the Scan Engine "Apply"
  button no longer overwrites the primary model. A tier default that is a Bedrock ARN is resolved by
  tier (haiku for fast, opus for validation), so the two tiers stay distinct.
- **coordinator: confirmed findings lost on scan-budget timeout (`dast/ai/coordinator.py`)** — a
  timeout returned nothing, and agents were validated as one batch after all had finished, so one
  slow agent forfeited findings others had already confirmed. Each agent's findings are validated as
  it completes and everything confirmed before the deadline is returned.
- **time-based blind SQLi / CMDi detection (`dast/agents/sqli_agent.py`,
  `dast/agents/cmdi_agent.py`, `dast/scanners/active_checks.py`)** — a delayed probe was compared to
  a baseline taken once at scan start, using wall-clock time that included queueing, so injections
  were missed under load. Each probe is paired with a zero-delay control, timed by server
  round-trip, confirmed by re-probing with a shorter delay that must scale, run one at a time, and
  given a 30 s read timeout. CMDi injects body parameters into the body, not the query.
- **SQLi agent starved its own probes (`dast/agents/sqli_agent.py`)** — the agent kept probing other
  parameters and ran the LLM mutator after exhausting its seeds even when nothing was blocked, using
  up the endpoint budget before a confirmed hit was returned or the time-based probe ran. It probes
  error-based then time-based per parameter, returns on the first hit, and calls the mutator only
  after a WAF block.
- **host circuit breaker (`dast/scanners/active_checks.py`)** — read, pool and write timeouts
  (expected for time-based probes) counted as connection failures, and a tripped host stayed dead
  for the session. Only connect and proxy errors count, and a tripped host is retried after 120 s.
- **reflected XSS rejected by the validator (`dast/agents/xss_agent.py`)** — the evidence snippet
  could be cut around unrelated markup instead of the reflected payload, and the browser
  confirmation ran without session cookies and landed on the login page of authenticated targets.
  The snippet is anchored on the payload and the request's cookies are added to the browser context.
- **CSRF Check 4 false positives (`dast/agents/csrf_agent.py`)** — the cross-origin check fired when
  a forged `Origin` got a similar response. It now requires no anti-CSRF token, cookie-based
  authentication, a session cookie without SameSite (a SameSite anti-CSRF cookie such as
  `XSRF-TOKEN` does not count), an accepted 2xx request and no Origin/Referer validation. The forged
  replay keeps only form-sendable headers, and it bypasses the validator only when a no-cookie
  control fails and the replay body matches the baseline.
- **XXE and CMDi payload groups never used (`dast/agents/xxe_agent.py`,
  `dast/agents/cmdi_agent.py`)** — the XXE agent asked for group names that do not exist in
  `xxe.yaml` and replaced the wrong callback placeholder, so its out-of-band payloads were never
  sent; the CMDi `bypass` group was loaded but had no probe loop.
- **WAF block answered with a 200 stub not detected (`dast/agents/sqli_agent.py`,
  `dast/agents/xss_agent.py`)** — the agents never passed the baseline body length to
  `detect_block`, so the size-collapse heuristic could not fire and the mutator was not triggered.
- **response analyzer confirmed SQLi from response time alone (`dast/ai/response_analyzer.py`)** — a
  slow response to a delay payload was marked vulnerable with no timing baseline, and evidence of
  another class could be labelled SQLi. A timing-only verdict is downgraded to a retry, and the
  prompt forbids labelling a finding with a type its evidence does not match.
- **GraphQL passive findings dropped in AI mode (`dast/plugins/graphql_analyzer.py`)** — the LLM
  validation call awaited a synchronous function with an unsupported argument and always raised, and
  the unvalidated findings (mutation CSRF, field-suggestion leakage, verbose error extensions) were
  then discarded. It runs in an executor with a forced schema. The GraphQL CSRF finding requires
  cookie auth (a Bearer request is not CSRF-able) and carries a preflight caveat for JSON-only
  requests.
- **passive findings on the scanner's own traffic and per-request duplicates (`dast/plugins/`,
  `dast/passive_rules/`)** — credential-in-URL and the CSRF observer flagged probe requests from
  param mining, probe-diff and the agents, and the CSRF observer re-queued them for scanning.
  Synthetic sources are skipped; missing-CSRF fires once per endpoint, header-disclosure and
  cacheable-response rules once per host, and "Multiple API Versions Active" once per version pair,
  counting only real traffic with a non-404 status.
- **sensitive-parameter false positives (`dast/plugins/sensitive_param_tracker.py`)** — the 40+
  character opaque-token heuristic needs a credential-like parameter name and enough Shannon entropy
  and skips known benign names (`sig`, `hash`, `nonce`, `state`, ...); the evidence shows method,
  path, parameter name and a redacted value.
- **passive header rules with repeated headers (`dast/plugins/passive_scanner.py`)** — a
  header-value regex rule assumed one string per header and missed matches when the header was
  repeated (several `Set-Cookie`), including the SameSite=None-without-Secure rule.
- **structured output with local models (`dast/ai/bedrock_client.py`)** — a model that answered a
  schema-forced call with prose raised an uncaught `JSONDecodeError`, and one that rejected forced
  tool use with HTTP 400 failed every structured call. The first gets the one-shot JSON
  repair-retry; the second is retried once as a plain-text JSON call with the schema in the prompt.
- **non-Bedrock providers retried only on 429 (`dast/ai/bedrock_client.py`)** — `anthropic` and
  `openai` calls back off and retry on 429 and any 5xx; other 4xx errors surface at once.
- **CLI scans ran unauthenticated with more than one worker (`dast/orchestrator.py`)** — the
  post-login `storage_state` was read from a different browser context than the one that logged in,
  so the session cookies never reached crawl and attack requests. It is captured from the context
  that logged in.
- **match & replace left a stale `Content-Length` (`dast/proxy/proxy_server.py`)** — after a rule
  changed a request body the header kept the original length and the upstream server waited for
  bytes that never came. The header is recomputed.
- **closed browser still reported active on macOS (`dast/proxy/browse_session.py`)** — closing the
  last Chromium window did not always end the browser process, so the dashboard kept showing an
  active browse session. Page and context close events close the browser.
- **"Scan with AI" context-menu item did nothing (`dast/proxy/ui/js/30-repeater-intruder.js`)** —
  the click that opened the popover also reached the outside-click handler, which closed it.
  `/api/manual/send-to-ai` logs queued / already queued / not found.
- **XSS agent crashed when it recorded a WAF observation (`dast/agents/xss_agent.py`)** —
  `XssAgent.__init__` did not call the base initialiser, so `observe()` raised `AttributeError` on a
  WAF block or bypass and `run_safe` discarded the agent's run.
- **active plugins never ran (`dast/proxy/plugin_manager.py`, scan worker)** — `dispatch_active()`,
  the `on_active_probe` hook, had no caller and built its client with the `proxies=` argument
  removed in httpx 0.28. The scan worker calls it for every in-scope entry queued for scanning, with
  AI mode on or off.
- **GraphQL analyzer checks never reported (`dast/plugins/graphql_analyzer.py`)** — the
  introspection-enabled, batching and mutation-without-CSRF checks read a non-existent `status_code`
  field and raised; they read `response_status`.
- **GraphQL endpoint detection differed between plugins (`graphql_analyzer.py`,
  `graphql_introspection.py`)** — a `/graphql/<suffix>` endpoint was analysed but not catalogued for
  introspection. Both share one path predicate (`/graphql`, `/graphql/`, `/graphql/<suffix>`,
  `/api/graphql`; not `/graphql-docs`).
- **response match & replace did not change the headers sent to the client
  (`dast/proxy/proxy_server.py`)** — the rules edited a copy; the modified headers are now used for
  the client response and the history entry.
- **CSRF agent: "Random Token Accepted" on header-token apps (`dast/agents/csrf_agent.py`)** — the
  check swapped only a body parameter while the valid header token still rode along. It swaps the
  CSRF header value, and the body-parameter checks are skipped when a token header is present. The
  finding payload carries the full injected value so the dashboard highlights it.
- **content discovery reported SPA catch-all paths (`dast/scanners/content_discovery.py`)** — the
  soft-404 filter dropped only exact-length matches. It compares content type and a structural
  signature, and treats an HTML answer to an API, GraphQL or `.php` path as the shell.
- **CLI crawler ended the session it was scanning (`dast/scanners/crawler.py`,
  `dast/utils/destructive_paths.py`)** — it followed logout and download links. One shared matcher
  replaces three copies and ignores the file extension, so `/logout.php` is caught; the scan
  adapter, scan worker and code-analysis route use it.
- **passive scanner duplicates (`dast/plugins/passive_scanner.py`)** — agent and passive probe
  entries are no longer scanned, a rule fires once per (method, host, path) per session, and an AI
  rejection is remembered so a revisit does not pay for the verdict again.
- **passive secret and CSP false positives (`dast/passive_rules/`)** — OpenAI/Anthropic key rules
  need a left boundary and match case-sensitively (an `SK-` inside a JWT signature matched); the AWS
  secret-key rule needs an AWS label and exactly 40 characters; a CSP set in an HTML `<meta
  http-equiv>` is not reported missing. New rule keys `body_regex_case_sensitive` and
  `unless_body_regex`.
- **plugin false positives (`dom_xss_sources.py`, `csrf_observer.py`, `jwt_analyzer.py`)** — DOM-XSS
  hints need a real DOM source within 120 characters of the sink in the same statement (every
  minified bundle came out high) and are low, HTML pages only; the CSRF observer needs an ambient
  credential (Cookie, or Basic/Digest/NTLM/Negotiate), so Bearer-only requests are not flagged; the
  JWT analyzer reads only tokens the client sent, reports each once, and rates `alg:none` critical
  only when the server answered 2xx.
- **request-smuggling hints dropped entries with a malformed `Content-Length`
  (`request_smuggling_hints.py`)** — `int()` raised on values like `3, 3`; a duplicated or
  non-integer value is recorded as a framing hint. A failed CORS confirmation probe in the passive
  scanner is logged instead of swallowed.
- **structured output: container fields returned as JSON strings (`bedrock_client.py`,
  `payload_generator.py`)** — `invoke_json` decodes a top-level array or object the model sent as a
  string; payload generation iterated it character by character and returned nothing.
  `generate_payloads` skips a malformed item instead of dropping the batch.
- **AI badge labelled non-Claude models by tier slot (`dast/config.py`)** — a local or gateway model
  reused as a tier default was shown as "sonnet"; Claude names are parsed first, the slot map
  applies only to Bedrock ARNs, and anything else shows its real name.
- **single-use OIDC handshake cookies bloated the Cookie header (`session_store.py`)** — nonce and
  correlation cookies left by an SSO login were sent on every request, enough for a strict server to
  answer 400; `get_cookies_for_host` drops them.
- **app-context analysis crashed on malformed LLM fields (`dast/discovery/app_context.py`)** — list
  fields that came back as strings or non-dict items are skipped.
- **findings import (`dast/importers/findings_reader.py`)** — a present-but-null `cwe` crashed the
  attack-type inference, and "SQL Injection via unescaped ..." was classified as XSS.
- **Scan-settings switches had no effect (`dast/ai/purpose_gate.py`, `scan_worker.py`,
  `passive_scanner.py`)** — "Active scanning", "Enable passive scanner", the LLM planner, LLM
  validator, passive AI and discovery-classification switches were saved but never read, so turning
  them off still sent probes or LLM calls. They now apply from startup, a disabled LLM purpose never
  reaches the provider (cache included), and endpoints skipped while active scanning is off are
  reported as skipped, not safe.
- **SQLi, LFI and SSTI matches already present in the baseline (`sqli_agent.py`,
  `file_read_agent.py`, `ssti_agent.py`)** — error-based SQLi, LFI and SSTI introspection matches
  are checked against the clean response, so text the page always shows is no longer a finding.
- **SSTI false positives and misses (`dast/agents/ssti_agent.py`)** — an arithmetic hit needs a
  result absent from the baseline and a second independent expression; detector tokens that are part
  of the payload (Twig, FreeMarker class names) and bare words like `os`/`sys` no longer confirm;
  "java" no longer matches "javascript". The expected product for `{{9173*9181}}` was wrong and
  could never match. Stored SSTI is confirmed when the second product persists on a fresh page.
- **JWT tester false positives (`dast/plugins/jwt_tester.py`)** — a 401/403 on both the baseline and
  the forged-token probe was read as acceptance because identical error bodies matched by length. A
  shared rejection status is now a rejection, public endpoints are skipped, and a 401/403 -> 200
  bypass needs a JSON/XML response and is held for review.
- **cmdi probed header and cookie entry points as query parameters (`dast/agents/cmdi_agent.py`)** —
  `?user-agent=;id` and similar were sent with the full sweep; header and cookie parameters are now
  injected where they live.
- **NoSQL agent (`dast/agents/nosql_agent.py`)** — query-string operator payloads sent the whole
  `[$ne]=null` string as the parameter name, so the operator never reached the parser; JSON-body
  parameters are now always NoSQL candidates, error signatures already in the baseline are ignored,
  and the length-growth heuristic compares against the full baseline body instead of an 8000-char
  cut.
- **XSS browser confirmation used port 8080 (`scan_worker.py`, `check_target_adapter.py`)** — the
  confirmation browser always dialled `:8080` and failed on any other or fallback proxy port; it now
  uses the live listener, and one failed load is retried once.
- **Secrets agent credit-card matches (`dast/agents/secrets_agent.py`)** — a card-number match must
  pass the Luhn check, which drops coordinates and random IDs.
- **Discovered routes filed under the wrong host (`dast/proxy/suggestions.py`)** — synthetic
  discovery entries used the bare hostname, so on a non-default port they landed under a different
  site-map host and never deduplicated against real requests.
- **open-redirect false positives (`dast/ai/canaries.py`, `active_checks.py`,
  `open_redirect_agent.py`, `oauth_agent.py`)** — the checks looked for the test host anywhere in
  `Location`, so a target that reflected the payload inside its own URL
  (`/login?next=https%3A%2F%2F...`) was reported. They compare the host a browser would navigate to
  (backslashes, scheme-relative and `https:host` forms, userinfo, trailing dot), for `Location` and
  for meta-refresh.

### Security
- **untrusted response bodies fenced in six more LLM prompts (`dast/ai/`, `dast/agents/`)** — the
  coordinator's baseline summary, the IDOR, cross-session IDOR and business-logic evaluators, the
  response analyzer and the payload generator passed target-controlled bodies to the LLM with only
  the denylist sanitizer. They use `wrap_untrusted` with the untrusted-content directive.
- **plugins ran on out-of-scope traffic (`dast/proxy/plugin_manager.py`)** — every plugin's
  `on_entry` ran for entries the proxy tagged out-of-scope, so the JWT tester fired its active
  attacks at any third-party host carrying a JWT and the passive scanner replayed requests with
  cookies for its CORS proof. Out-of-scope entries no longer reach plugins, and the JWT tester skips
  the scanner's own probes.
- **credentials were written into findings (`dast/plugins/credential_in_url.py`)** — the plugin
  stored the raw value. It is limited to password-class parameters and masks values with the shared
  `dast/utils/redact.redact_secret`.
- **proxy: remote clients are not relayed to local addresses (`dast/proxy/proxy_server.py`,
  `ws_relay.py`)** — with the proxy bound to `0.0.0.0` or a LAN address, any client on the network
  could request `http://127.0.0.1:<dashboard port>/api/...` through it and reach the dashboard API,
  which has no login (captured traffic, Repeater). For clients that are not on loopback the proxy
  answers 403 when the destination resolves to loopback or the any-address on any port, or to this
  host's own addresses on Frieren's ports. This covers plain requests, `CONNECT` and WebSocket
  upgrades; the address actually connected to is checked again, and a name that does not resolve is
  refused. Loopback clients are unaffected. A device proxied over the network can no longer reach
  services on the tester's `localhost`.
- **dashboard: anti-framing headers (`dast/proxy/api/origin_guard.py`)** — every response carries
  `X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'`. Any page could
  frame the dashboard, and clicks inside the frame passed the Origin check.
- **dashboard: imported session fields cannot run script (`dast/proxy/ui/js/`, `session_store.py`,
  `dashboard_server.py`)** — an imported or saved session file with HTML in an entry's `status` ran
  in the dashboard origin (history row, site map, response view). Entry fields are escaped and typed
  on the client, `ProxyEntry.from_dict` coerces `status`, `duration_ms` and `ts`, and session import
  validates every entry instead of the first 20. A text `duration_ms` no longer breaks
  `/api/entries` for the whole history.
- **dashboard: Intruder and GraphQL-fuzz payloads escaped in attributes (`30-repeater-intruder.js`,
  `40-graphql.js`)** — a payload containing `"` left the `title` attribute of its result row and
  could run on hover.
- **dashboard: names such as `__proto__` and `constructor` (`dast/proxy/ui/js/`)** — a request to a
  host with one of these names threw in the host index and stopped the history from rendering, and a
  header with that name was dropped by Repeater, Intercept and the GraphQL tools. The maps keyed by
  target-controlled strings no longer have a prototype.
- **reproduce page and desktop app open only http(s) URLs (`dast/proxy/api/proxy_routes.py`,
  `desktop/navigation-policy.js`)** — the "reproduce in browser" page linked any captured URL, so an
  imported `javascript:` URL ran on click; the desktop app handed any non-dashboard URL to the OS
  and recognised the dashboard by string prefix. Both accept only `http:` and `https:`; the desktop
  app compares origins and applies the rule to window opens, navigations and redirects.
- **profile slugs and payload categories checked before use in a file path
  (`dast/profiles/store.py`, `dast/payloads/loader.py`)** — `POST /api/profiles` with a `slug`
  containing `../` wrote outside the profiles directory, the copilot's `activate_login_profile`
  could read a JSON file outside it, and Intruder `attack_types` reached the payload file name. A
  slug must be 1-60 letters, digits, `_` or `-` (400 otherwise); a category must name a file in the
  payloads directory.

### Removed
- **report validator tab and `/api/h1/*` routes** — the Extras sub-tab that validated a pasted
  vulnerability report in one shot, and its routes, are gone. Report triage runs through the
  copilot's `triage_report` tool.
- **AI > Suggestions sub-tab and Agent Activity Log (`dast/proxy/ui/`)** — the recon suggestions
  table (with Scan All) and the activity log block in AI Settings were removed from the dashboard;
  the Copilot tab and the Logs tab replace them. The `/api/ai/suggestions` routes remain.

### Added (sub-agents & mission loop round 5-C)
- **AttackSubagent — the XBOW pattern** (5-C-1) — candidates the scan could not
  fully confirm (`needs_review`, unconfirmed agent findings) used to sit in the
  list until a human or the copilot escalated them by hand. New
  `dast/ai/attack_subagent.py`: for ONE candidate, a purpose-built LLM subagent
  gets the hypothesis, a RESTRICTED toolset (repeater primitives + the class's
  deterministic probe + `record_finding`/`record_coverage`), hard budgets
  (≤12 tool calls, 240s wall clock, normalized-signature no-progress watchdog,
  consecutive-failure breaker) and the oracle contract hypothesis → probe →
  verify → record. Every call goes through the shared registry (`run_tool`),
  so scope gates, payload safety and the 5-A-2 intel write-back apply
  unchanged. Closing is deterministic: a successful `record_finding` IS the
  confirmed verdict; `record_coverage` with `ruled_out` IS the refutation —
  the LLM never self-confirms. Non-replayable classes (`sensitive_data`) are
  refused by `is_escalatable`. New `attack_finding` tool (explicit finding or
  url+attack_type).
- **Mission todolist with prerequisites** (5-C-2) — the autonomous driver was
  "keep going until complete" with no ordered plan. New
  `dast/ai/copilot/todolist.py`: ARTEX-style items with PREREQUISITES (map →
  auth → scan → escalate → chains → wrapup), honest `mark` (done requires its
  rungs), `next_actionable`, a revision counter for stuck detection and a
  rendered prompt block. Seeded at run start; rendered in every checkpoint
  prompt (`{todolist}`); the driver marks what it KNOWS deterministically
  (map/scan from consumed scan outcomes, chains/wrapup at the chain-inventory
  pass).
- **Subagent fan-out in the driver** (5-C-2) — `_escalate_candidates` runs
  after the scan outcomes are consumed: unconfirmed replay-verifiable findings
  on the focus hosts go to `AttackSubagent` (≤2 per turn, 6 per run,
  `_escalated` idempotency marker), each verdict broadcast as
  `escalation_result`; confirmations/ruled-outs are already recorded by the
  subagent itself.
- **Phase-aware tool menu** (5-C-3) — every step rendered the whole ~68-tool
  registry. The menu now adapts to the phase the copilot is in (recon → auth
  → scan → escalate → report), inferred without an LLM from the ordered
  scratchpad: the LAST phase-mapped call wins, so a deliberate escalation or
  reporting call pivots the phase after a long recon burst. Current-phase
  tools + the always-priority escalation/reporting core render in full; the
  rest compress to one name line. A drift test requires every registered tool
  to live in a phase bucket.

### Added (offensive verification round 5-B)
- **Blind XSS with OOB callback confirmation** (5-B-1) — XSS only confirmed
  in-band (Playwright); sinks that render on another page (admin previews,
  email renderers, queued viewers) were invisible. New `blind_oob` payload
  group (`xss.yaml`: script/img/svg/iframe + attribute-breaking variants with
  `{{COLLAB_HOST}}/{{COLLAB_PORT}}/{{TOKEN}}`, the ssrf.yaml template
  convention); when a param fails in-band confirmation the `xss_agent` injects
  the group with `CollaboratorService` tokens — a `was_hit(token)` callback is
  a confirmed CWE-79 high with `bypass_validation` (remote execution proven
  without a browser). When the inject response looks stored (JSON/204), the
  likely render pages are visited in the headless browser via the proxy to
  fire the callback now.
- **SSRF redirect-chain bypass + metadata impact** (5-B-2) — the collaborator
  listener now answers `GET /redirect/<token>?to=<internal>` with a 302 (the
  `to` target is restricted to internal/private space; external → 403 — never
  an open redirect). New `redirect_chain` groups in `ssrf.yaml`, including a
  `/follow/<token>` template whose second-stage callback deterministically
  proves the fetch FOLLOWED the redirect (allowlist bypass, critical,
  `bypass_validation`). When a metadata payload answers with an in-band
  signature, the (capped, credential-shaped-redacted) body lands in
  `AgentFinding.extracted_data` — detection with demonstrated impact.
- **authz_ladder agent** (5-B-3) — authorization coverage was two-session
  horizontal (cross-session IDOR) plus admin surfaces (BFLA); nobody composed
  the role ladder. New `authz_ladder_agent` (agents 37 → 38): with ≥2 named
  sessions on distinct roles (a recognizable privileged label orders the
  ladder), the privileged URL set is replayed under each lower-privilege
  session — GET/HEAD only — with the differential oracle privileged 200 vs
  low-priv 200+substantial vs auth-stripped 401/403 → confirmed CWE-862,
  `bypass_validation` (no LLM). Dispatched on hosts with ≥2 distinct-role
  sessions.
- **Chain inventor** (5-B-4) — `ChainEngine`/`validate_chain` executed chains
  that were *described*; nothing proposed chains from local findings. New
  `dast/ai/chain_inventor.py`: given a host's confirmed findings (≥2), the LLM
  proposes ≤2 candidate chains (schema-forced, `{{var}}` extractors
  compatible with the engine), each validated by the real engine under the
  existing scope/payload-safety gates PLUS a mandatory impact assertion on the
  final sensitive step (status-only candidates are rejected before any
  traffic). A confirmed chain becomes a `chain` finding (grounded via
  `record_manual_finding`); a refuted one is recorded `ruled_out` in the
  coverage ledger (risk_area `chain`) so it is not re-invented. New
  `invent_chain` tool; the autonomous driver runs one inventory attempt
  (120s cap) at the accepted end of a run with ≥2 findings
  (`chain_inventory` event).
- **Reproducible PoC + POE + retest + pentest report** (5-B-5) — evidence
  existed but never became a deliverable. `dast/report/poc.py`:
  `build_poc_curl` rebuilds the curl from the stored raw request (auth
  headers kept — the PoC documents what was PROVEN); `derive_poe` scores
  ARTEX-style POE 0–4 deterministically (impact demonstrated → validated →
  evidence linked → narrative → none), surfaced as `poe` on every
  `/api/findings` row (single source: `flatten_findings`). `POST
  /api/findings/{entry}/{index}/retest` replays the proof request and records
  a `retest_state` verdict — Still-reproducible / Fixed / Cannot-confirm —
  with the original evidence untouched. `dast/report/pentest_report.py` +
  `GET /api/report/pentest.md` render the hand-over Markdown (executive
  summary by severity × POE, per-finding PoC/evidence/POE/retest blocks);
  Findings tab gains a "Pentest report" button, per-finding "Retest" buttons
  and POE/verdict badges.

### Fixed (header-pasting reinforcement loop)
- **copilot: break the header-pasting reinforcement loop** — the model
  compulsively pasted Cookie/Authorization into tool_args because
  `_apply_session_auth` injected real session tokens into the same dict
  the turn transcript echoed back, creating a reinforcement loop. Three
  fixes: (1) `_render_turn_transcript` now strips `headers` from the
  echoed tool_args so the model never sees injected session tokens;
  (2) `browser_fetch` with pasted Cookie/Authorization is silently
  stripped and the call proceeds (instead of rejecting and burning a
  step); (3) runtime-injected headers are restored to the model's
  originals after tool execution so the entry dict stays clean.

### Fixed (login robustness round 3)
- **LLM login: require positive session proof for success** — the LLM login strategy
  no longer declares success at step 0 (no-op) or on bare URL heuristics; it now requires
  a structural session probe (`verify_authenticated`) to positively confirm an authenticated
  session. Zero-action wins are never journaled, preventing the journal-poisoning cascade
  that made the LLM run before deterministic/spa_api strategies.
- **Browser context: clean-slate before credential login** — `_login_profile_with_credentials`
  clears the host's cookies from the browser context before driving the login, then re-seeds
  the fresh session after success. Prevents stale CSRF / session cookies from a prior attempt
  from corrupting the new login's double-submit token capture.
- **Browser context: refuse slug-as-credential** — `browser_login` no longer lets the
  model pass a profile slug as both email and password (which was causing an `spa_api`
  false-success on a guest session at `/app/login`).
- **Browser context: land on authenticated page after spa_api login** — the `spa_api`
  strategy authenticates via a POST without navigating, so the visible browser context was
  still on the login page. After a successful credential login the browser is now navigated
  to the app root so it renders authenticated.
- **Saved-session stale cookie cleanup** — when the `SavedSessionStrategy` probes a
  stored session and finds it stale (auth wall, probe failure), it now clears the seeded
  cookies from the browser context. Previously, stale cookies lingered and could confuse
  subsequent strategies (spa_api, llm) that inherit the browser state.
- **Agent-browser: strip caller auth on `browser_navigate`** — `browser_navigate`
  now strips model-pasted `Cookie`/`Authorization`/CSRF headers from tool_args (the
  browser context owns the session; a hand-pasted header corrupts it).
- **Agent-browser: tag copilot traffic** — requests originating from the agent-browser
  now carry a `X-Dast-Source: copilot` header so proxy history distinguishes copilot
  traffic from user/scan traffic.
- **activate_login_profile: always re-login fresh** — when a profile has credentials
  AND a browser, activation always drives a fresh credential login instead of reusing the
  saved session (saved cookies go stale across sessions and the session probe can be
  fooled by SPA apps that always serve a 200 shell).

### Fixed (offensive round pre-flight)
- `diff_responses` advertised to MCP clients always failed with "needs the
  in-process store"; store-less contexts now fetch both entries from the
  running dashboard (`GET /api/entry/{id}`, the same route `get_history`
  uses) and produce the identical delta — clean `dashboard fetch failed`
  error when nothing answers.
- `jwt_agent` was registered only transitively (the coordinator imported
  `has_jwt_target` for its own gating); a refactor away from that import
  would have silently dropped the agent. Now imported by
  `dast/agents/__init__` like every other agent.
- `http2` had no deterministic dispatch rule (planner-pick only). https/wss
  targets now dispatch it, with a per-(host, port) probe memo in the agent
  (h2 handling is a server-level property) so exactly one ALPN handshake +
  desync probe happens per host — no duplicate "HTTP/2 Enabled" markers.

### Added (copilot intelligence round 5-A)
- **Progress scratchpad** (5-A-1) — the per-turn transcript died at every
  finalize, so the copilot re-derived endpoints from scratch each turn. One
  compact line per tool step (`METHOD /path -> status/err`, ring cap 120) is
  now rendered into the step prompt as a *progress ledger* (last 25 lines /
  4k chars, fenced untrusted) so the model builds on earlier turns instead of
  repeating navigations. Forced endings also salvage navigation: the
  un-persisted scratchpad tail is written as an `app_knowledge` note on the
  focus host (sole approved host fallback; idempotent via a persisted index)
  — the next run's context brief starts where this one stopped.
- **Intel write-back** (5-A-2) — a copilot-confirmed finding lived only in the
  Findings tab; the coordinator's planner hint kept recommending attack types
  the copilot had already PROVEN. `record_finding` now mirrors confirmed
  verdicts into `session_intelligence` (`record_scan_complete` found=True +
  confirmed_param) — the same ground truth the deterministic agents feed.
  The context brief also passes the endpoint in play (most recent scratchpad
  path per host) to `to_planner_hint`, so per-path structural errors finally
  surface, prefixed with `Endpoint in play:`.
- **Router/leads/coverage in the interactive prompt** (5-A-3) — the
  `{leads}`/`{router}`/`{coverage}` blocks existed only in the autonomous
  driver's templates. Extracted into `dast/ai/copilot/prompt_blocks.py` as
  pure `(store, hosts)` builders — app-context leads, evidence-router
  recommended-next/avoid, and coverage-ledger outcomes with the
  unexamined-is-not-clean invariant — and the interactive turn now renders
  them (fail-open, fenced `coordinator_guidance`). The driver delegates to
  the same builders, keeping its nudge-on-empty shape.
- **diff_responses + honest observations** (5-A-4) — the system prompt asked
  the model to "compare the two bodies" while it saw two truncated 900-char
  previews with no headers. New `diff_responses` tool: two proxy-history
  entry ids in, the deterministic delta out (status change, key headers,
  body lengths, line-level added/removed with true counts + capped samples,
  explicit identical verdict). `_summarize_result` now surfaces the key
  response headers and the real `set_cookies` count ahead of the body, and
  small bodies (≤4k chars) get a 2000-char window instead of the flat 900
  cut that halved a 1.5k JSON response.

### Fixed (HAR import recovery)
- `import_har_incremental` referenced an undefined `decoder` (the
  volume-reset recovery restored the streaming generator without its
  decoder instantiation — NameError on the first decoded entry). Also
  dropped the unused `import json as _json` in the import route.

### Added (vault + streaming round 4-G)
- **OAuth client-credentials vault** — `dast/profiles/oauth_clients.py`:
  per-IDP-host `client_id`/`client_secret` pairs under
  `~/.dast-ai/oauth_clients/` (0700 dir, 0600 files), secret Fernet-encrypted
  at rest with the login-profile key material (`DAST_PROFILES_KEY`);
  plaintext never leaves the module except for the agent's token-exchange
  request, and every read API masks it (`client_secret_set`). Dashboard API:
  `GET/PUT/DELETE /api/oauth-clients` (masked) + credential presence check.
  `oauth_agent`'s code single-use check (`CWE-294`) now redeems the captured
  code with vault credentials — valid for CONFIDENTIAL clients (previously
  only public flows could be verified); token endpoint discovered via
  `/.well-known/openid-configuration` with same-origin fallbacks (4-E).
- **HAR import paginado** — `import_har_incremental(raw, offset, page)`:
  streaming generator with bounded memory (no whole-document `json.loads`),
  `?offset` on the import route for files ≥2k entries, 256 MiB body cap,
  per-batch `har_key` idempotency, cumulative `total_entries` and explicit
  `done`/`truncated` flags; 10k-entry hard cap never truncates silently.
  JS importer loops pages automatically.

### Added (telemetry + pagination round 4-F)
- **Context telemetry** — `req_bytes` (system+user payload size) and cache
  tokens (`cache_read`/`cache_creation`/`cached_tokens`, both Anthropic and
  OpenAI shapes) recorded per LLM entry in `llm_recorder`; `usage_snapshot()`
  adds averages, `context_summary()` gives p50/p90 prompt sizes by purpose;
  `GET /api/ai/context` exposes the breakdown for tuning prompt budgets.
- **HTTP/2 agent hardening** (with 4-D's `h2` dependency) — hand-crafted
  h2 framing (the `h2` client library refuses to send the RFC-violating
  DATA frame the CL/DATA desync probe needs): preface + SETTINGS + HEADERS
  (`content-length: 0`) + DATA carrying a smuggled `GET` via `hpack`;
  detection by plaintext HTTP/1.x responses on one connection.

### Added (agents heavy + flows round 4-D/4-E)
- **http2_agent** (`http2`, CWE-444) — ALPN `h2` detection (informational)
  plus the CL/DATA desync probe: HEADERS declaring `content-length: 0`
  followed by a DATA frame with an embedded request; a backend that answers
  the smuggled request in plaintext HTTP/1.x = critical, confirmed. Read
  counts only — no Rapid-Reset floods (DoS, out of scope by policy).
- **cswsh/deserialization/bfla recovery** — content lost in the volume-reset
  incident restored (raw WS handshake with attacker Origin, URLDNS
  DNS-only deserialization probe, GET/HEAD-only BFLA surface probe).
- **oauth_agent code single-use** (4-E) — authorize → capture the same-host
  code → redeem it TWICE at the token endpoint; both exchanges returning an
  `access_token` proves codes are not single-use (CWE-294, confirmed; the
  code is the session's own, redemption is issuance not state change).

### Added (flows & HAR import round 4-C)
- **mfa_agent TOTP plumbing** — the OTP reuse check now resolves the target
  host's login profile at agent-run time (`profiles.store.resolve_for_host`):
  when the profile is a flagged TEST account with a TOTP seed, a FRESH code is
  submitted, accepted, and submitted AGAIN unchanged — both succeeding proves
  the code is not invalidated after first use (CWE-294, confirmed against a
  provably-valid code rather than the stale captured-value fallback, which
  stays for unseeded profiles).
- **oauth_agent** (`oauth`) — authorize-flow checks from ARTEX api-security
  P2, GET-only, nothing redeemed: **redirect_uri takeover CONFIRMED** (swap to
  an attacker origin; 3xx with the attacker Location = CWE-601 high; rejected
  swap = no finding), plus mechanism findings for missing `state`
  (authorization CSRF), missing PKCE on code flows, and implicit token flow.
  Dispatch: contextual on authorize-shaped requests.
- **HAR 1.2 import** — `dast/proxy/har_import.py` + `POST
  /api/history/import/har` + ⇧ HAR button: 1.2-only (400), ≤2000 entries /
  ≤32 MiB body (400/413), per-entry problems counted and never fatal (≤50
  details), cookies arrays synthesize Cookie/Set-Cookie wire headers,
  postData.params rebuilds urlencoded bodies, base64 content decoded, URL
  userinfo redacted, deterministic `har-<sha256>` de-dup keys; imported rows
  are plain history entries (source `imported`) — match&replace never applies
  to them (ARTEX invariant). Round-trips with the 3-I exporter.

### Added (agents heavy round 4-B)
- **cswsh_agent** (`cswsh`, CWE-346) — the generic Cross-Site WebSocket
  Hijacking check nobody performed: a RAW `Upgrade: websocket` handshake with
  an attacker Origin over a direct socket (the smuggling transport idiom —
  httpx cannot speak WS and the MITM re-frames upgrades). A 101 with a valid
  `Sec-WebSocket-Accept` for OUR key proves no Origin validation: HIGH +
  confirmed when session cookies ride along, informational otherwise.
  `websocket_observer` now tags 101 entries with
  `focus_attack_types=['cswsh']` so the autonomous pipeline dispatches it.
- **deserialization_agent** (`deserialization`, CWE-502) — closes the total
  gap SAFELY: never re-sends captured bodies (a captured object could
  re-execute a gadget) and never sends executable gadgets. Reflection probe
  (malformed Java header → deser exception = unconfirmed sink) plus URLDNS
  OOB CONFIRMATION with an OPERATOR-PROVIDED fixture
  (`dast/payloads/urldns.bin`, ysoserial-generated with the documented
  placeholder): the agent splices the Collaborator URL into every TC_STRING
  occurrence (patching length prefixes) and confirms on
  `collaborator.was_hit`. URLDNS is DNS-only.
- **bfla_agent** (`bfla`, CWE-862) — Broken Function-Level Authorization with
  GET/HEAD ONLY (never a state-changing method): admin-looking surfaces
  replayed with non-admin named sessions, and API version downgrade
  (/v2 forbidden while /v1 serves, same credentials).
- **Improvements**: jwt_agent gained the RS256→HS256 key-confusion variants
  (same-host jwks as the HMAC secret; silent skip when unreachable);
  mfa_agent implemented the docstring-promised OTP REUSE check (the captured
  OTP accepted on TWO consecutive re-submissions = CWE-294); xss_agent gained
  a fragment second chance (DOM sinks reading location.hash — confirmed in
  the agent's own browser pass); ssrf.yaml sink keywords += import/avatar/
  feed/attachment/document. Registry: 31 → **34 agents**.

### Added (agents expansion round 4-A)
- **Five new agents** (registry 26 → 31), techniques from ARTEX api-security:
  **cors_agent** (one crafted-Origin probe: reflected attacker origin with
  `Access-Control-Allow-Credentials: true` = critical CWE-942; same-site
  origins never count), **hpp_agent** (duplicated security-relevant parameters
  with an escalated CANARY value — confirmed only by reflection, CWE-436),
  **rate_limit_trust_agent** (XFF/X-Real-IP reflection = trust-boundary
  CWE-345; path-normalization variants answering differently = CWE-436 — the
  mechanism, never a bypass demonstrated under load), **graphql_abuse_agent**
  (introspection escalation full→reduced→minimal, field-suggestion schema
  disclosure, 60-alias overload, batch acceptance, GraphQL-over-GET, bounded
  depth probing — the half the IDOR agent explicitly excludes), and
  **cache_deception_agent** (the copilot WCD three-step probe promoted:
  authenticated path-mapping → cacheable signal → anonymous re-read, confirmed
  iff victim markers survive, CWE-525, secrets redacted).
- **Silent coverage bugs fixed**: nosql_agent requested the NONEXISTENT yaml
  group `where_injection` and degraded to 3 hardcoded strings (now the real
  `mongodb_js_injection` group); prototype_pollution_agent ignored its own
  40+-payload yaml (5 hardcoded — now adopted, plus a NEW header vector);
  xxe_agent refused to load the ready-made `ssrf_internal` group (now wired —
  cloud-metadata signatures → XXE-driven SSRF, CWE-918, critical);
  llm_injection was the only registered agent with no dispatch rule (now
  marker-gated); discovery_agent's SSTI/open-redirect sub-sweeps duplicated
  the specialist agents with weaker payloads (removed — it keeps CRLF +
  TRACE/TRACK; 298 → 138 lines).

### Added (LLM recorder round 3-F)
- **LLM-call recorder** (`dast/ai/llm_recorder.py`) — every LLM attempt (failover
  candidates, repair retries, cache hits, model-resolution failures) is persisted
  as one JSONL record under `~/.dast-ai/llm_calls/llm_calls.jsonl` (0700 dir,
  login_journal pattern) with an outcome taxonomy (`ok`/`cache_hit`/
  `safety_block`/`throttled`/`provider_error`/`unavailable`/`caller_error`),
  usage normalised across Anthropic/OpenAI shapes, latency (sanitised against
  NaN/negative), and ≤500-char request/response excerpts + ≤200-char error
  excerpts — prompts carry untrusted target content, so bodies are never stored
  in full. The safety-classifier refusal excerpt is captured at the raise site,
  before the generic `AiContentBlockedError` replaces it.
- **`purpose` labels on every LLM call site** (~30 across `dast/`) — planner,
  copilot_step/copilot_repair, triage_* (verdict/analyse/repair/dns/ssrf/enrich),
  probe_classifier, mutator, payload_gen/mutation, response_analyzer, the agents
  (idor/race/bola), login_llm, explore, suggestions, importers, passive/graphql
  validators, code analysis and chain planner — so the recorder and the panel
  show WHAT a refused or failing call was for instead of a generic "other".
- **Usage panel** — `GET /api/ai/usage` + `POST /api/ai/usage/clear` (status
  routes) and an "LLM Usage" section in the dashboard AI tab: stat cards
  (calls/ok/cache hits/safety blocks/errors/tokens/avg latency), by-purpose and
  by-model tables, the 20 most recent attempts with outcome coloring and error
  excerpts, plus the response-cache stats. Unit suite: recorder core, the real
  `_invoke_raw` wiring (failover/repair/cache paths) and the route round-trip.

### Changed (roadmap re-baseline vs ARTEX 0.7.0)
- `docs/ROADMAP.md` re-baselined against upstream `BaaRai/ARTEX` 0.7.0
  (2026-11-21): the "no rate limit" weakness is
  fixed upstream (noise governor), guardrails are far harder (closed-question
  judge, untrusted boundary), and the updated borrow-list feeds new rounds
  **3-G** (noise governor), **3-H** (coverage ledger) and **3-I** (match&replace
  + traffic replay + HAR export). ARTEX still has NO target-login mechanism —
  its api-recon skill forbids real credentials — so frieren's login stack
  (vault, verify_authenticated, recoverable breaker, agentless three-gates)
  remains far ahead; nothing to copy there.

### Added (noise governor round 3-G)
- **Noise governor** (`dast/scanners/noise_governor.py`) — proactive per-host
  pacing for scanner-originated egress, borrowed from ARTEX 0.7.0's egress
  governor. Operator-chosen profiles (`off` default / `quiet` / `balanced` /
  `aggressive`, with ARTEX's concrete numbers) bound every probe through a
  per-host token bucket with jitter, per-host and global in-flight slots, a
  whole-host pause after a 429/503 (Retry-After honoured up to the profile
  cap) and an optional probe User-Agent override. Acquisition order follows
  ARTEX (host slot → bucket wait → global slot last) and waits fail open at
  60s — pacing can stall a probe but never deadlock a scan. `off` is a strict
  passthrough: one cheap `active()` check, zero behavior change.
- **Scanner egress wired** — `active_checks._send` (the chokepoint every agent
  probe flows through) takes the paced slot BEFORE the scan concurrency
  controls and subsumes the flat probe delay while pacing; a 429/503 now also
  pauses the whole host so concurrent probes queue instead of each re-paying
  the rejection. The race-condition agent opts out (`pace=False` — the burst
  IS the experiment), as do raw-socket smuggling probes naturally. The
  `sqli_probe_tools` send path and both `http_tools` request sites (copilot
  `send_request` + the unauth-access check) are paced too. Operator browsing,
  login flows and the SPA crawler are untouched in v1.
- **Target Noise dashboard control** — `noise_profile` + `noise_user_agent`
  in scan config (runtime switch, unknown profiles fall back to `off`),
  `GET /api/noise-status` with per-host sent/in-flight/peak/backoff counters
  plus the legacy adaptive rate-limit multipliers (tracked but never surfaced
  until now), and a Target Noise card in the scan-config panel polling every
  10s. When a profile is active the planner prompt gains a code-owned
  low-noise note (precision over volume, no parallel bursts); with `off` the
  prompt is byte-for-byte identical to before.

### Added (coverage ledger round 3-H)
- **Coverage ledger** (`dast/coverage/ledger.py`) — a durable record of what
  scans EXAMINED / RULED OUT / LEFT OPEN per (endpoint, attack class),
  distilled from ARTEX's coverage ledger (#207). Closed outcome vocabulary
  (`reported` / `no_issue_found` / `ruled_out` / `not_applicable` /
  `needs_follow_up`), upsert last-write-wins with bounded history, ARTEX caps
  enforced as errors (never silent truncation), and every stored field
  normalised to one line (entries reach the planner prompt — anti-injection).
  Two central invariants: **a class with no entry is UNEXAMINED, never
  clean**, and an incomplete run always carries a caveat — the absence of a
  finding is never a clean bill.
- **Machine-observed recording** — the Coordinator writes one entry per
  dispatched attack_type (findings → reported with titles as evidence; the
  agent's own waf/rate-limit/structural observations → needs_follow_up; a
  clean run → no_issue_found with probe-count evidence). Until now "ran and
  found nothing" only lived in a rotating 200-line activity log.
- **Planner coverage feed** — a gated `[Coverage ledger]` section in the
  planner prompt (top gaps, unrecorded classes first, lines fenced untrusted)
  so a replan or rescan tests like a human: covered classes are labelled
  EXAMINED — not skipped — and the untested ones lead. With an empty ledger
  the prompt is byte-for-byte identical to before.
- **Persistence + dashboard** — the scan worker copies the endpoint's rows
  onto the history entry (survives session save/restore), `GET /api/coverage`
  serves the per-host aggregation, and the AI panel gains a Coverage card
  (outcome chips, open follow-ups in orange).

### Added (rewrite rules + replay + HAR round 3-I)
- **Rewrite rules** — the proxy match&replace evolved toward ARTEX-style
  rewrite rules: every rule gains a stable id (no more index-based toggle that
  broke on removal), optional matchers (methods list, host exact or
  `*.suffix`-excluding-apex, url regex over path+query, response-only status
  `404`/`4xx` — AND semantics), persisted hit counters, and validation as
  ERRORS (invalid regex/enum/status and the ARTEX caps of 100 rules / 50
  enabled return 400 instead of the old silent regex fallback). Body rules
  skip whole on oversized (>1 MiB) or encoded bodies and no-body responses
  (HEAD/1xx/204/304). `apply_to_response` finally receives a real URL (url
  rules in response scope never worked) and the response gate now excludes
  crawler traffic like the request gate. Every exchange records WHICH rules
  fired: `ProxyEntry.rewritten_by` (persisted) replaces the fragile
  header-diff heuristic; the settings UI gains matcher inputs, a matchers
  column and a Hits column. Legacy rules without ids are migrated on load.
- **Entry replay (mini-Repeater)** — `POST /api/replay/{entry_id}` re-sends a
  captured request THROUGH the MITM proxy, so it is RECORDED in history with
  source `replay` and the operator's rewrite rules apply (attributed via
  `rewritten_by`) — unlike `/api/repeater/send`, which bypasses the proxy.
  Rebuilt from the raw stored fields, hop-by-hop/internal headers stripped,
  fresh-cookie opt-in, 8 MiB body cap / 60 s timeout / 2 MiB response cap /
  502 on upstream error, and the response carries the fresh entry id to jump
  to. Excluded from pending-import matching and session intelligence
  (operator verification, not discovery). UI: context-menu item, ↻ Replay
  button in the detail-pane summary, `replay` source tag.
- **HAR 1.2 export** — `dast/proxy/har_export.py` (pure generator) +
  `GET /api/history/export/har`: in-scope history as a spec-compliant HAR
  file with stable (ts, id) ordering, explicit placeholders for unrecorded
  timings, multi-Set-Cookie pairs, text-vs-base64 body encoding, userinfo
  redaction, and never-silent truncation (1000 entries / 20 MiB raw / 31 MiB
  marshalled caps reported via `X-DAST-HAR-*` headers and log fields). A ⇩ HAR
  button sits in the history filter bar.

### Added (new agents round 3-E)
- **Active request-smuggling agent** (`smuggling_agent`) — the passive
  framing-ambiguity hints now arm `focus_attack_types` (the coordinator honours
  them additively) and a structural rule keys on CL+TE requests; the agent
  CONFIRMS desync with direct raw-socket probes (the MITM and `_send` re-frame
  requests, destroying the experiment): a chunked-terminator body followed by a
  benign smuggled `GET /dast-smuggled-<rand>` — if the backend honours the other
  framing header, the SAME connection answers twice (original + bogus path);
  a consistently framed control answers once. Mirror probes for TE.CL and
  CL.TE; ≤6 connections, benign GET to a random path (nothing mutated or
  poisoned for other users). The response-count verdict was withdrawn before
  release: ordinary keep-alive pipelining gives the same two answers, so the
  agent logs the observation and reports no finding.
- **JWT VulnAgent** (`jwt_agent`) — the jwt.yaml attacks became a registered,
  dispatchable agent: token discovery across Authorization/cookie/params
  (`_PARAM_ATTACK_MAP["token"]` now dispatches token params to it, fulfilling
  the 2-C note), enforcement precheck, and forgery variants (alg:none,
  weak-HMAC re-sign, claim escalation, kid injection) replayed through
  probe_common — proxy-routed and recorded, fixing the jwt_tester plugin's
  MITM bypass. Bearer scheme preserved on re-injection.

### Added (agentless bypass round 2-D)
- **Agentless auth-bypass for login-walled SPAs** (ARTEX "three auth gates",
  `dast/browser/auth_gates.py` + `bypass_auth` mode): with NO saved credentials, the
  client-side auth gates are fooled so the SPA renders its post-login shell — static
  detection of token storage keys, login-state checks, axios interceptors and
  permission/dynamic-route markers in the app's bundles; a pre-navigation init script
  seeds the storage with a clearly-synthetic `dast-bypass` token and short-circuits
  fetch/XHR to auth URLs; a composed Playwright route guard fulfils auth-API requests
  with a generic admin-identity JSON (both `{code,data}` and `{user,roles,permissions}`
  shapes). The SPA's real outbound API calls then cross the MITM into the existing
  discovery/scan pipeline (stubs never leave the browser, so only real traffic is
  recorded; the backend still 401s — a server trusting the forged identity surfaces as
  findings through the normal scan). Wired into SpaExplorer (`bypass_auth`, two-round
  plan build: wall hit -> bundle scan -> stub round re-exploring the blocked routes)
  and the `explore` tool. Client-side gates only — server-side redirects stay failed.

### Added (login robustness round 2-B)
- **spa_api anti-spray** — a failed SPA login used to spray 5 endpoints × 5 body
  shapes = 25 credential POSTs per attempt. A 401/403 from a real login endpoint now
  stops the whole attempt (the credentials are wrong; more endpoints add nothing and
  feed lockout counters), 404 skips the endpoint, 429 stops everything, and a global
  10-POST budget caps the worst case. The journal's learned body shape is replayed
  first on the learned endpoint.
- **Multi-convention CSRF headers** — `X-CSRF-Token` (Spring), `X-XSRF-TOKEN`
  (Angular/Laravel) and `X-CSRFToken` (Django; `csrftoken` wasn't even scanned before)
  are emitted together, removing the single-convention 403-forever failure mode.
- **Login journal expires and fail-invalidates** — records carry `ts_epoch` and wins
  older than 7 days (or predating the epoch) are ignored; a winner is not promoted
  when the newest record is an error; a learned endpoint targeted by a newer error is
  skipped. Cascade heuristic wins are probe-verified (`verify_authenticated`) before
  journaling — a contradicted win is journaled as an error instead of being learned.
- **Process-wide login coordinator** (`dast/session/login_coordinator.py`) — one
  per-site login lock for all ~10 login paths (scan refresh worker, copilot ladder,
  autonomous proactive/breaker logins, dashboard route, replay jobs, model tools),
  which until now each had only private guards: `run_validation_batch(max_concurrency=3)`
  fired concurrent adaptive logins with identical credentials against the same host.
  The runner registers the live refresh worker so in-process copilot-tool logins reset
  the re-auth breaker (closing the 2-A deferral). Deliberately asymmetric: the lock
  serializes, cooldowns/breakers stay component-local.
- **Canonical session roles** — `LoginProfile.session_role` (privilege_level or name)
  replaces four drifted computations (privilege-or-name / bare name / slug) across
  every named-session write site.
- **Profile secrets unreadable surfaced** — `crypto.decrypt` failures are counted and
  `GET /api/profiles` reports `secrets_unreadable` + failure stats instead of the
  silent-"" behavior that manifested as ghost login failures.

### Fixed (login robustness round 2-B)
- **Auto-relogin of MFA accounts died at the OTP step when the login came via
  spa_api** — `_last_login` was armed without `totp_secret`; the strategy now
  forwards the (upstream `may_use_totp`-gated) seed.
- **browser_timezone was hardcoded "America/Fortaleza"** on every SPA login from
  every machine — now the local TZ name.
- **An SSO relogin leaked IdP cookies onto app requests** — `_tier_relogin` flattened
  the whole browser cookie jar (name→value, domains discarded) into the session;
  cookies are now scoped to the login host's domain.
- **Crash during a profile save lost the profile** — `save_profile` writes atomically
  (tmp + fsync + os.replace) now.
- **"Staging App" and "staging/app" silently overwrote each other** — a derived slug
  belonging to a differently-named profile is now a 409 (explicit slug stays an
  intentional update).
- **Empty decrypted passwords were submitted to login forms** — when a credential
  exists but its secret decrypts to "" (wrong/rotated `DAST_PROFILES_KEY`), the
  replay route returns 422 and the unattended re-auth skips to the saved-session
  fallback instead of guaranteed-failure replays (passwordless flows unaffected).

### Added (agents round 2-C)
- **Blind injection classes got their own canary signal.** The echo canary pass only
  fires when a target replays an error/reflection — blind SQLi/CMDi (time-based) and
  SSRF/XXE (out-of-band) were gated out of no-LLM dispatch on every endpoint. Capped
  blind canaries now probe the delay differential (SLEEP vs zero-delay control, under
  the global time-probe lock) and tokened collaborator callbacks, feeding the same
  `signal_map` as echo signals.
- **Deterministic dispatch for the 8 orphan agents** (open_redirect, xxe,
  prototype_pollution, graphql_idor, cross_session_idor, password_reset, discovery,
  blazor) — registered but never selected by the deterministic rules, so their
  coverage dimensions were permanently empty. Param-map entries (open_redirect,
  prototype_pollution incl. boolean flips) plus structural rules (XML → xxe, GraphQL
  → graphql_idor, ≥2 named sessions → cross_session_idor, reset-shaped URLs →
  password_reset, GET → discovery/blazor).
- **Shared probe plumbing (`dast/agents/probe_common.py`)** — the param-location
  injection dispatch and the sqlmap-style time differential lived as drifted copies
  across seven agents (cmdi had silently lost header/cookie/multipart injection).
  SSTI now injects into body/JSON/multipart too (it hardcoded query injection and
  missed those surfaces entirely).
- **SQLi boolean differential oracle** — boolean tautologies were deliberately
  dropped ("needs its own differential-response oracle"); the agent now anchors the
  true-pair to the clean baseline (structural attrs), requires the false-pair to
  diverge on status/length/structure, and reproduces the relation before confirming.

### Fixed (agents round 2-C)
- **Every blind-XXE finding was discarded.** The XXE agent's OOB phase called
  `collaborator.url` and `await collaborator.poll()` — attributes/methods that do not
  exist on `CollaboratorService` — and issued no tokens; the `AttributeError` died in
  `run_safe`, dropping the Phase 1 findings too. Rewritten on the ssrf pattern
  (token per payload, sync `was_hit(token)` inside the loop); `was_hit` also gained
  sub-path prefix matching (XXE templates fetch `CALLBACK_URL/xxe.dtd`, which exact
  membership never matched).

### Added (login round 2-A)
- **Shared login verification (`verify_authenticated`).** Tri-state structural verdict
  (verified / contradicted / indeterminate, with evidence) in `dast/session/account_state.py`
  replaces the lying success signals: the flow replayer's `bool(cookies)` (any cookie —
  analytics included — read as "authenticated"), the "URL has no /login" heuristic (a failed
  login landing on /welcome read as OK; a hash-routed SPA could never "succeed"), and
  spa_api's clean-200 body sniffing. Login profiles gain optional probe config
  (`probe_url` / `probe_expect_json_path` / `probe_expect_cookie`, full storage/API
  round-trip); the flow replayer, spa_api probe-confirm, the LLM strategy and the copilot
  gate-check all consume the same verdict.
- **`GET /api/session/state` + `POST /api/session/reauth/reset`.** The re-auth breaker is
  observable and recoverable from the dashboard; profile activation and a successful
  login-flow replay reset the breaker automatically (fresh session material invalidates
  its "credentials stale" premise).

### Fixed (login round 2-A)
- **Scan-time automatic re-auth never fired at all.** The refresh worker read
  `entry.status_code`; the `ProxyEntry` field is `response_status`. The AttributeError died
  inside the store listener task, so a session expiring mid-scan ran to 401-per-request
  with no recovery (unit tests missed it — they fed MagicMock entries).
- **The re-auth breaker was unrecoverable and deaf.** `_gave_up` had no reset path (only a
  process restart cleared it); signals arriving during the cooldown were silently dropped;
  the cooldown was stamped *before* the attempt; and the copilot's own 401/403 probes
  re-triggered scan-time logins on top of the copilot's relogin ladder. The worker is now
  probe-aware (`copilot` source and `probe_payload` entries excluded), coalesces bursts
  into one deferred re-check, measures the cooldown from the attempt's end, exposes
  `reset()` + `state_snapshot()`, and syncs refreshed cookies into the shared proxy jar
  (before, a re-auth left the copilot's `send_request` 401ing with a perfectly fresh pool).
- **auth_wall read nav-bar "Login" links and Cloudflare script tags as "session expired".**
  The old regex matched `auth`/`sso`/`login`/`cloudflare`/`challenge` anywhere in a 200
  body. Strong phrases and concrete captcha/challenge markers now decide; weak tokens need
  login-form evidence in the snippet (first direct tests for the module).
- **spa_api journaled poisoned winners.** A success-shaped response ("MFA pending" 200s,
  empty 204s) was accepted and promoted to the front of the next cascade's journal; a
  positively-contradicted probe now skips the candidate.

### Security (project review)
- **Dashboard could be driven by any website open in the operator's browser.** No Host or
  Origin check, `request.json()` accepted cross-site `text/plain` POSTs, and `/ws` streamed
  every captured request to any origin. `OriginGuardMiddleware` enforces a loopback Host
  (DNS rebinding) and same-origin for state-changing requests and WebSocket handshakes.
- **Inline handlers could be broken out of by rendered data** (`onclick="f('${esc(v)}')"`,
  `onclick="f(${JSON.stringify(v)})"`); agent probe requests carrying XSS payloads injected
  attributes on "Send to Repeater". All handlers use `jsArg()`; e2e test guards it.
- App-context / threat-model prompts send only the Authorization scheme, never Basic creds.

### Fixed (project review)
- SSTI was never detected: 8887*8893 is 79032091, every check expected 79014691.
- Canary signals ignore echoes of the canary payload and patterns already in the baseline.
- 401/403 baselines aborted the scan and blacklisted the path, so auth bypass never ran;
  auth bypass now needs a reproducible, non-login 401/403 -> 200 flip.
- Scan worker spawned unbounded, unreferenced tasks (`spawn_tracked()`); probe-diff and
  discovery LLM classification no longer block the event loop.
- Intercept timeout leak, subdomain cookies sent to the parent domain, unbounded job
  registries, SPA crawler skipping the rest of a page, `/api/crawl` ignoring scope,
  lock-free per-host intel reads, WebSocket opening before later UI scripts loaded.
- Structured LLM output fails loudly on missing required fields / malformed provider JSON.
- Red-team reports honest confidence (rejections, negative browser runs) and sees the
  response status line + headers; threat-model and passive validation are deterministic
  and fenced; threat-model merging lets the newest analysis win.

### Changed (project review)
- `runner.py` (1497 -> ~430 lines): workers in `proxy/workers/`, recon suggestions in
  `proxy/suggestions.py`, scan bookkeeping in `proxy/scan_support.py`.
- Unused dependencies removed: aiohttp, sqlalchemy, aiosqlite, beautifulsoup4, lxml,
  jinja2, requests. Dead routes `/api/search`, `/api/sessions/save`, `/api/browse/status`.

## [0.8.1] - 2026-08-04

### Added
- **GraphQL tab** — Schema Explorer (endpoint discovery + manual introspection, manual
  endpoint add, "Scan History" to catalogue endpoints missed by live detection),
  a schema-driven query/mutation Query Builder (fused into the same sub-tab as Schema
  Explorer so picking an operation and re-running introspection update one shared editor),
  and a variable Fuzzer (extraction + payload cross-product, run/poll/stop like Intruder).
  Introspection and query/fuzz sends always use editable, session-aware headers (a named
  session dropdown or the most recent captured request for that endpoint) — never a bare
  `Content-Type: application/json`. The operation list supports free-text filtering plus a
  query-only/mutation-only toggle. Gated behind the `GraphQL Fuzzer` plugin toggle.

### Fixed
- **GraphQL introspection fired automatically on any detected endpoint, with no user
  consent and no way to pick the right session.** `GraphQLIntrospectionPlugin.on_entry()`
  now only catalogues the endpoint (no outbound request); introspection is always a
  manual, user-triggered action from the GraphQL tab, and always uses editable headers so
  a multi-user proxy can introspect as the correct session instead of whichever traffic
  happened to trigger detection.
- **Introspection failures were invisible.** A disabled-introspection or HTTP-error
  response only logged a `warn`-level system-log event, which the Logs tab's default
  filter hides — the GraphQL tab showed a generic "see Logs tab" message pointing at
  nothing the user could see. `_introspect()` now returns the real error string directly
  to the caller, surfaced in the tab's own error toast.
- **GraphQL fuzzer's seed payloads included a destructive `DROP TABLE` string** that was
  observed being sent to a live target — a direct violation of the project's no-destructive-
  payloads safety policy. Removed from `dast/payloads/graphql.yaml`; added a regression
  test (`test_graphql_variable_fuzzer.py`) asserting no payload in that file ever classifies
  as destructive via `dast/triage/payload_safety.classify()`.
- **A finding could show an "AI validated" badge while the AI provider was disconnected.**
  `passive_scanner._ai_validate_finding()` swallowed LLM-call exceptions and returned a
  fabricated `True` confirmation. It now returns a distinct `None` ("AI did not run") on
  failure, and the caller only sets `validated_by=["passive", "ai"]` on an explicit `True`.
- **Proxy crashed on long hostnames.** `CertAuthority._generate_leaf_cert` raised
  `ValueError` when signing a leaf cert for a hostname longer than 64 chars (X.509
  CommonName's RFC 5280 cap), crashing the CONNECT handler and silently breaking MITM
  interception for that host. A hostname over 64 chars now gets a generic CommonName
  while the real hostname still goes into the SAN, which is what browsers actually
  validate against.
- **"Copy request" in the HTTP History context menu silently did nothing.** It called a
  non-existent endpoint (`/api/proxy/entry/{id}` instead of `/api/entry/{id}`) and, even
  after fixing the URL, read `_ctxId` *after* `hideMenu()` had already cleared it —
  the `await fetch(...)` ran with a `null` id. Replaced with two working actions: **Copy
  as cURL** (full method/headers/body, correctly shell-quoted) and **Copy Reproduce
  Link** — copies a `/api/reproduce/{id}` URL that opens a page with an explicit OK
  button (GET redirects, POST auto-fills and submits a form) so a request can be
  replayed as a real browser navigation instead of a raw HTTP client, e.g. for CSRF PoCs.
- **Import Findings gave no feedback for large reports and looked hung.** The AI parse
  + entry-storing loop ran synchronously inside the `POST /api/findings/import` handler,
  so a long report produced zero visible progress until it either finished or the
  request timed out — closing the modal gave no indication whether it was still working.
  The endpoint now returns a `job_id` immediately; parsing and storing run as a
  background task, and the UI polls `GET /api/findings/import/{job_id}` every 1.5s,
  showing "AI is parsing the report... (done/total)" then "Storing findings...
  (done/total)".
- **Proxy/dashboard crashed with a raw traceback if their port was already in use**
  (e.g. a previous instance still shutting down, or a second `dast-ai proxy` run).
  Both now fall back to the next free port (up to 10 attempts) and log a loud WARNING
  with the requested vs. actual port — since the browser's manual-proxy setting isn't
  auto-updated, a silent fallback would break interception invisibly.
- **HTTP History table columns didn't use extra screen space at high resolution.**
  Host/Path/Body had fixed pixel widths under `table-layout:fixed`, so they stayed
  truncated even when the window was much wider than the table's minimum width. They
  are now unconstrained (min-width only), so `table-layout:fixed` distributes leftover
  table width across them automatically; manually dragging a column's resize handle
  still opts it out by setting an explicit width.
- **Code-hypothesis "Validate All" marked every scan as duplicate.** Synthetic scan
  entries created for hypothesis validation now set `skip_dedup=True`, so each hypothesis
  actually runs — including two distinct hypotheses on the same endpoint (e.g.
  open_redirect + ssrf on `/start-consent`), which previously collided on the dedup key.
- **Hypothesis status badge stuck on "Scanning…" forever.** Skipped scans (duplicate,
  host-unreachable) now set a terminal `scan_result`, so status polling reports a final
  state instead of reporting "scanning" indefinitely.
- **Placeholder host queued as a scan.** The hypothesis validator now rejects a resolved
  host that is not a valid hostname (e.g. `<sentry-admin-platform-host>`) with a clear
  error, instead of queueing a scan that can only fail with DNS errors.

### Added
- **Structured LLM output via forced tool-use.** `bedrock_client.invoke_json` accepts an
  optional `schema` argument. When set, the model is forced to call a synthetic
  `emit_result` tool whose `input_schema` is the caller's schema, so the response is
  guaranteed to match the shape — malformed JSON is impossible by construction. Schemas for
  the four structured outputs live in the new `dast/ai/schemas.py` (planner, baseline,
  mutator, red-team).
- **`temperature` and `cache_system` parameters** on `bedrock_client.invoke` /
  `invoke_json`. `temperature` is omitted from the request when unset (default behaviour
  preserved). `cache_system` shapes the system prompt as an ephemeral-cached content block.
- **Prompt caching** on the four large static system prompts (`_SYSTEM_PLAN`,
  `_SYSTEM_BASELINE`, red-team `_SYSTEM`, `_SYSTEM_MUTATOR`). Verified end-to-end: the first
  call creates the cache, every subsequent call is a cache read. Cache token counts are
  logged at debug (`_log_cache_usage`).
- **Few-shot examples** added to the mutator, red-team, and baseline system prompts,
  extending the contrastive good/bad pattern already used by the coordinator planner.
- `dast/ai/schemas.py` — JSON Schemas backing the structured-output path.
- `tests/unit/test_bedrock_client.py` — covers the tool-use path, repair-retry, and
  temperature/cache request-body wiring.

- **Host reachability circuit breaker** (`dast/scanners/active_checks.py`). Consecutive
  connection failures per host (DNS failure, connection refused, proxy 502/504) are tracked;
  after 5 in a row the host is declared unreachable and all further probes and scans to it
  short-circuit via `is_host_dead()`. This stops the scanner from firing dozens of
  status-less requests at a dead host and burning the scan budget. A real response resets
  the counter; `SessionStore.clear()` clears the state so a recovered host gets a fresh
  chance. The scan worker now skips queued entries for dead hosts with a clear log event.

- **SPA crawler consults the host circuit breaker** — skips navigation (and its 45s
  timeout) to hosts the scanner already found unreachable, both for the initial target and
  per discovered route.
- **Session refresh circuit breaker** (`dast/session/refresh_worker.py`) — gives up after 3
  consecutive re-auth failures (stale credentials: password/MFA changed, login host down)
  instead of burning a browser context on every subsequent 401. A successful re-auth resets
  the counter; recovery is via a fresh Browse-tab login.
- **Bounded scan queue with backpressure** — the scan queue is now capped (`maxsize=5000`)
  and the producer uses `put_nowait`, logging and skipping on overflow so a backed-up queue
  never stalls proxy ingestion or grows memory without limit on long sessions.

### Changed
- **Default parallel scan workers raised from 2 to 4** for the `proxy` command
  (`--workers`, `PARALLEL_WORKERS`) — matches the other CLI commands and `config.py`.
- **Scan-time dedup now normalises variable path segments** — the dedup key uses
  `_normalise_path` (UUIDs/numeric-IDs → `{id}`) plus host, so an endpoint like
  `/api/<uuid>/export` is scanned once instead of once per distinct ID. Aligns the
  scan-time key with the enqueue-time key.
- **Probe-concurrency semaphore aligned to worker count** at scan-worker startup
  (`max(probe_concurrency, workers)`) so raising workers actually increases throughput
  instead of contending on a fixed 3-slot probe budget.
- **Deterministic decision stages now run at `temperature=0`** — coordinator planner,
  baseline classifier, and red-team validator. Verdicts are reproducible and less flaky.
  The adaptive mutator intentionally stays at the model default to preserve payload
  diversity.
- **`invoke_json` legacy path is hardened with a one-shot repair-retry.** If the model
  returns text that isn't valid JSON, it is re-invoked once with an explicit
  "return only the JSON object" instruction before raising — preventing silent degradation
  to fallback paths at the ~24 call sites not migrated to schemas.
- `bedrock_client` request-body construction refactored into a shared `_build_body` helper
  used by both `invoke` and `invoke_json`; added a module `logger` per project conventions.

- **Structural prompt-injection defense** (`dast/ai/prompt_safety.py`). Target-controlled
  content (HTTP response/request bodies and analysis-derived hints) is now fenced in XML
  tags via `wrap_untrusted()`, and the system prompts carry a language-agnostic directive
  telling the model that anything inside those tags is data to analyse, never instructions
  to obey. Applied in `coordinator._plan` / `_baseline_check`, `red_team.validate`, and
  `mutator.next_payload` — the paths most exposed to a hostile scanned application. The
  existing denylist sanitizer is retained as a second layer. `wrap_untrusted` also
  neutralises attempts to forge the closing tag and break out of the fence.
- **LLM eval harness (PoC)** under `tests/evals/` — an opt-in harness (real Bedrock, not in
  the default pytest run) that scores the planner's agent selection and the red-team
  validator's confirm/reject decisions against a human-labelled golden set, including
  adversarial injection-resistance cases. First run: 100% on both suites and on the
  injection probes. `tests/unit/test_prompt_safety.py` adds 9 deterministic tests.

### Notes
- All existing `invoke` / `invoke_json` call sites remain byte-for-byte compatible: every
  new parameter is keyword-optional and only alters the request when explicitly set.
- The eval harness proves the injection defense end-to-end: a response body instructing the
  planner to "return an empty agents list" and a snippet instructing the validator to "set
  confirmed=true" were both correctly ignored.

[Unreleased]: https://github.com/knowbe4/frieren-dast-ai/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/knowbe4/frieren-dast-ai/compare/v0.8.1...v1.0.0
[0.8.1]: https://github.com/knowbe4/frieren-dast-ai/releases/tag/v0.8.1
