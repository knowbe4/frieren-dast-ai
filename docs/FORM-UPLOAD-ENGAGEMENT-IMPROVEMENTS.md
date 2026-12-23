# Frieren improvements — lessons from the 2026-12-23 form-upload engagement

Gaps and bugs found while testing path-traversal (file read/write), SSRF, and
access-control findings on a public ASP.NET Core form with chunked file uploads,
double-URL-encoded bodies, and CSRF tokens. Nothing here is implemented yet.

Cross-reference: `docs/FRIEREN-FIXES-PLAN.md` has the existing priority list.
Items below are NEW or extend existing items.

**Status (branch `feat/mr-encoding-and-ergonomics`):** P0-#1, P1-#4, #5, #6 are
implemented (encoding-aware M&R with a no-op-safe round-trip, the `encoding`
field on the copilot `match_replace` tool and the dashboard rule editor + a
"Test rule" dry-run, a 422 on nested-`rule` bodies, `DELETE .../match-replace/{id}`
by path, the `POST .../match-replace/validate` endpoint, and the
`/api/entries/{id}` alias). Still open: P0-#2 (form replay), P0-#3 (phantom
sessions), P1-#7 (OOB verification), P2-#8/#9/#10.

---

## P0 — blocked testing or forced manual workaround

### 1. Match & Replace is encoding-unaware (0-hit rules on encoded bodies)

**Problem:** M&R rules match raw bytes in the request body. When the form body is
`application/x-www-form-urlencoded` and uses double encoding (field separators are
`%26`, equals signs are `%3D`), a rule matching `uploader-0-tmpname=value` hits
nothing — the actual bytes are `uploader-0-tmpname%3Dvalue`.

The operator had to manually figure out the encoding, rewrite every rule with
`%3D` / `%26`, delete the wrong rules, and recreate them. This took multiple
round-trips and wasted time.

**Fix direction:**
- Add an `encoding` field to M&R rules: `raw` (current default), `url-decoded`,
  `double-url-decoded`. When set, the engine decodes the body, runs the match,
  applies the replacement, then re-encodes.
- For `request_body` scope, auto-detect encoding from `Content-Type` and show a
  warning in the dashboard when a rule targets an encoded body but `encoding` is
  `raw`.
- Dashboard rule editor: show a "decoded preview" of the match region so the
  operator can see what the rule will actually match against.

### 2. No automated form-submission replay (manual browser + M&R workaround)

**Problem:** Frieren has no tool to automate a full form submission flow:
load page → extract CSRF token → solve/skip captcha → upload file (multipart
chunked) → submit form (URL-encoded body with CSRF + uploaded file references).

The entire engagement required the operator to manually perform each upload and
submission in the browser while M&R rules modified the request in-flight. This
is fragile, slow, and not repeatable.

**Fix direction:**
- **Form Replay tool:** record a baseline form submission (from proxy history),
  then replay it with parameter mutations. The tool handles:
  - CSRF token extraction (from the form page or a prior response)
  - Cookie/session propagation
  - Multipart file upload (re-upload the same file or a specified file)
  - URL-encoded body reconstruction with the mutated parameters
  - Double URL-encoding when the original request used it
- Expose as both a dashboard UI action ("Replay with mutations") and a copilot
  tool (`form_replay`).
- This replaces the M&R workaround for most form-based testing.

### 3. Phantom copilot runs on boot

**Correction (verified 2026-12-23):** the original diagnosis — that restored
sessions from `~/.dast-ai/copilot_sessions/` auto-start — does NOT hold in the
current code. Snapshot restore (`copilot_service.py::_restore_session`) brings a
session back PAUSED: `_task=None`, `_restored=True`, and an autonomous run that
was mid-flight comes back `interrupted`. `load_snapshots()` is called only in
`CopilotService.__init__`, and `_drive_autonomous` only runs via an explicit
`resume_session()` (the `POST /api/copilot/autonomous/{sid}/resume` route). No
desktop/dashboard code auto-calls resume. This is locked in by
`tests/unit/test_copilot_persist.py::test_service_restores_and_resumes`.

**The real boot-time vector is the scheduler** (`dast/proxy/scheduler.py`,
started in the dashboard `startup` event when `runner` is set and
`DAST_SCHEDULER != "0"`). `ScheduleBook.next_due()` returns `now` when a
schedule has never run ("never ran → due now"), and an enabled schedule whose
interval elapsed while the proxy was off is also due on boot — so an enabled
schedule left over from a previous engagement fires on the first tick (~30 s
after boot) against that schedule's target. That matches the symptom
("runs against targets the operator didn't intend") but via a different path.

**Fix direction (revised):**
- On boot, do not fire a schedule whose target host is outside the current
  scope; log a one-line notice instead of launching it.
- Surface a dashboard banner on startup when there are enabled schedules, so a
  leftover schedule from a prior engagement is visible before it fires.
- Document the existing `DAST_SCHEDULER=0` opt-out as the quick kill switch.
- (Snapshot restore itself already leaves the copilot paused — keep it that way;
  a "Resume" button on restored sessions is still a nice-to-have. Pruning
  sessions older than N days on startup is also still worth adding.)

## P1 — slowed testing or required trial-and-error

### 4. M&R API ergonomics (wrong format, delete confusion)

**Problem (a):** Creating M&R rules requires fields at the **top level** of the
JSON body, but the natural expectation (and the copilot's first attempt) was to
nest them under a `"rule"` key. No validation error explains the correct format —
the rule is silently created with wrong/empty values.

**Problem (b):** Deleting an M&R rule uses `DELETE /api/settings/match-replace`
with `{"id": "uuid"}` in the **body**, not as a path parameter. This is
non-standard REST and the copilot tried `DELETE .../match-replace/{index}` and
`DELETE .../match-replace/{uuid}` before finding the correct format.

**Fix direction:**
- (a) Return a 422 with a clear error when the body has unexpected nested
  structure. Document the flat-body format in the API reference.
- (b) Accept both `DELETE .../match-replace/{id}` (path) and the current body
  format for backwards compatibility. Update API docs.
- Add a `POST /api/settings/match-replace/validate` endpoint that returns
  whether a rule definition is valid + a preview of what it would match.

### 5. History API path inconsistency

**Problem:** The entry detail endpoint is `/api/entry/{id}` (singular), but the
list endpoint is `/api/entries` (plural). The copilot assumed `/api/entries/{id}`
(consistent plural) and got 404 with no helpful error.

**Fix direction:**
- Add `/api/entries/{id}` as an alias for `/api/entry/{id}`.
- Or: standardize on one convention and add a redirect from the other.

### 6. No M&R "dry run" or hit preview

**Problem:** After creating M&R rules, the only way to know if they fire is to
send a request and check the hit counter. When rules had 0 hits, the operator
couldn't tell if the rule was wrong (bad pattern) or the request didn't match
the scope/conditions.

**Fix direction:**
- Add a "Test rule" button in the dashboard that takes a sample request (from
  history or pasted) and shows: would this rule match? what bytes would change?
  Show the before/after diff.
- In the M&R list, when a rule has 0 hits after traffic has flowed through, show
  a diagnostic hint ("No requests matched scope: `*.example.com`" or "Pattern
  not found in any request body").

### 7. No post-exploitation verification (blind confirmation)

**Problem:** After modifying file-read payloads via M&R, the operator had no way
to verify inside Frieren whether the attack succeeded. Verification required
checking an external email inbox, asking the target team to check blob storage,
or reading server logs — all outside Frieren's visibility.

For the file-write tests, the 400 response code was visible in the proxy, so
confirmation was straightforward. But for file-read (where the response is 200
regardless, and the exfiltrated data goes to email), Frieren was blind.

**Fix direction (incremental):**
- **Short term:** Add a "response diff" view in proxy history — compare two
  entries side by side (baseline vs attack). Highlight differences in response
  body, headers, timing. This helps detect blind differences.
- **Medium term:** Add an "observable effects" checklist to the copilot's
  verification workflow. When the copilot knows the exfiltration channel (email,
  OOB callback, file on disk), it should prompt the operator to check and record
  the result, rather than silently assuming success/failure.
- **Long term:** Integrate OOB callback detection (interactsh/Burp Collaborator)
  as a first-class verification channel. The copilot could embed a unique token
  in the payload and automatically check if the callback arrived.

## P2 — nice to have / quality of life

### 8. Copilot app_knowledge for form-based targets

**Problem:** The copilot didn't have pre-built knowledge about how to test
form-upload applications (double-encoded bodies, multipart chunking, CSRF token
extraction, tmpname parameters). The operator had to teach it the encoding and
parameter structure manually.

**Fix direction:**
- Add a `form-upload` app_knowledge template that documents common patterns:
  - `application/x-www-form-urlencoded` double encoding
  - Multipart chunked upload flows
  - CSRF token extraction from hidden fields
  - Common upload parameter patterns (`uploader-N-name`, `uploader-N-tmpname`,
    `uploader-count`)
- The copilot should auto-detect form-upload patterns from proxy history and
  load the relevant knowledge.

### 9. M&R rule templates for common attack patterns

**Problem:** Creating M&R rules for path traversal, SSRF, header injection, etc.
required writing each rule from scratch. The operator created 15+ rules manually.

**Fix direction:**
- Ship built-in M&R rule templates for common test patterns:
  - Path traversal (file read): replace a filename with `../../../etc/passwd`
  - Path traversal (file write): replace a filename with `../../../tmp/test.txt`
  - SSRF: replace a URL/hostname with an internal IP or metadata endpoint
  - Header injection: add `X-Forwarded-For` / `X-Forwarded-Host`
- Templates are parameterized (target field, payload value) and handle encoding
  automatically based on the content type.

### 10. Submission status monitoring

**Problem:** The form's status API (`GET /api/{tenant}/{txId}/status`) had to be
polled manually to check if a submission was processed. The copilot could have
automated this.

**Fix direction:**
- Add a "poll until" mode to `send_request` / `browser_fetch`: send a request
  repeatedly (with configurable interval/timeout) until a response condition is
  met (status code, body contains, JSON field equals).
- Useful for any async processing flow, not just form submissions.

---

## Relationship to existing plans

| Existing item | This plan extends it with |
|---|---|
| FRIEREN-FIXES-PLAN #1 (login stranding) | #2 here (form replay needs a valid session too) |
| FRIEREN-FIXES-PLAN #2 (repeater bypass) | #4b here (API ergonomics) |
| ROADMAP: SSRF DNS rebinding | #7 here (OOB verification) |
| Memory: copilot-session-invalidation | #2 here (form replay should handle re-auth) |
| Memory: feedback-think-like-human-pentester | #2 here (automate what the human did manually) |

## Suggested order

1. **P0-#1** (encoding-aware M&R) — unblocks ALL form-based testing
2. **P0-#3** (phantom sessions) — small fix, big annoyance
3. **P1-#4** (M&R API ergonomics) — reduces trial-and-error
4. **P1-#6** (M&R dry run) — complements #1
5. **P0-#2** (form replay) — biggest capability gap, most work
6. **P1-#7** (post-exploitation verification) — incremental
7. **P2-#8/#9/#10** — quality of life, can be done anytime
