# Usage

## First run

```bash
make proxy                  # asks you to confirm authorization; AUTHORIZED=1 skips the prompt
```

1. The dashboard opens at `http://127.0.0.1:8088`.
2. Set your browser's HTTP and HTTPS proxy to `127.0.0.1:8080`, or use Discover >
   Browse, which opens a browser already routed through the proxy.
3. Trust the CA once: [INSTALL](INSTALL.md#trust-the-proxy-ca).
4. Browse the target. Requests appear in Traffic > History, findings in Findings.

| Task | Command |
|---|---|
| Other ports | `make proxy PROXY_PORT=9090 DASHBOARD_PORT=9099` |
| Log in before scanning | `make proxy AUTH_URL=https://app.example.com/login USERNAME=me PASSWORD=secret` |
| Is it running | `make status` |
| Stop | Ctrl+C, or `make stop` from another shell |

A busy port makes the proxy take the next free one and print a WARNING; update your
browser if that happens. `AUTH_URL`, `USERNAME` and `PASSWORD` are read from the make
command line only, never from the environment. Logs: `~/.dast-ai/logs/`.

## The dashboard

The sidebar has seven areas. Each one reopens on the last view used.

| Area | Views |
|---|---|
| Overview | Summary (what needs you first), Scan queue, Logs |
| Findings | Findings, Reports (pentest report, SARIF, FedRAMP) |
| Traffic | History, Site map, Intercept, WebSockets |
| Discover | Browse, Crawl, Content, Logins, Source code |
| Test | Repeater, Intruder, GraphQL, Decoder (text and JWT), Interactions |
| Copilot | Copilot |
| Settings | AI & models, Scope & rules, Plugins, Proxy setup |

- **Right-click** a request, a finding, selected text or a field for the commands that apply
  to it. Shift + right-click opens the browser's menu. Shift+F10 opens it from the keyboard.
  On `POST`/`PUT`/`PATCH` entries, **Replay form workflow (CSRF + upload)** (`POST /api/form-replay/{id}`)
  refreshes single-use CSRF tokens and cookies from the form page, re-runs any upstream file-upload
  pre-step (`tmpname`), and preserves baseline wire encoding (including `double-url-encoded` `%3D`/`%26`).
- **Findings** lists by severity; the arrow keys move through the list. The Requests tab puts the
  original request beside the one the scanner sent and marks what changed. When only one request
  was recorded, it says so. False positives and fixed findings are in the state filter.
- **Repeater** compares a request with the one sent before it (Compare with previous).
- **Intercept** compares what arrived with what will be sent (Show changes).
- **Theme** in the sidebar: system, dark or light.

## CLI tools through the proxy

```bash
eval "$(uv run dast-ai proxy-env)"
```

This sets `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` and the CA variables read by curl,
Python, Node, git, pip and the AWS CLI. Options: `--proxy-port`, `--shell fish|powershell`.

Run it in a separate shell, never in the one that starts Frieren. Frieren's own HTTP
clients read `HTTPS_PROXY` too, so its LLM calls and its upstream requests would go back
into its own proxy.

## Desktop app

```bash
make desktop-install        # once, about 200 MB of Electron
make desktop                # add AUTHORIZED=1 to skip the authorization dialog
```

The window runs `uv run dast-ai proxy` in the repo and shows the dashboard. Busy ports
are replaced by free ones. Packaged builds (`make desktop-dist-mac`, `desktop-dist-linux`,
`desktop-dist-win`) still need uv and this checkout. Developer notes:
[desktop/README.md](../desktop/README.md).

## Named sessions

Multi-account agents (cross-session IDOR, the authorization ladder) need two or more
named sessions with different roles. Create them in Discover > Browse >
Multi-User Testing, or from cookies and headers you already have:

```bash
curl -s http://127.0.0.1:8088/api/named-sessions -H 'Content-Type: application/json' \
  -d '{"name": "alice", "role": "user", "domain": "app.example.com", "cookies": {"session": "abc"}}'
```

`GET /api/named-sessions` lists them; `GET /api/named-sessions/diff?a=alice&b=bob` shows
which cookies, headers and JWT claims differ. They live in memory: a restart drops
them.

## Scheduler

Recurring autonomous copilot runs. A running `dast-ai proxy` fires them; the CLI only
edits `~/.dast-ai/schedules.json`.

```bash
uv run dast-ai schedule add --name nightly --every 1440 \
  --run-json '{"objective": "Map and test the app", "focus_hosts": ["app.example.com"]}'
uv run dast-ai schedule list
uv run dast-ai schedule enable nightly --off
uv run dast-ai schedule remove nightly
```

`--run-json` takes the body of `POST /api/copilot/autonomous`. The minimum interval is 5
minutes, and a schedule never overlaps itself. The same actions are on `/api/schedules`.
`DAST_SCHEDULER=0` stops the proxy from firing schedules.

## WebSockets

The proxy relays WebSocket upgrades and captures the frames of in-scope connections.

- Traffic > WebSockets lists connections and messages. Edit a message and replay it on a
  fresh socket (`POST /api/websocket/replay`). Out-of-scope URLs are refused.
- Scans of a captured handshake run `cswsh` (cross-site hijacking) and `ws_injection`
  (SQLi and XSS payloads in JSON message fields).

## Traffic archive

Every completed request is also written to `~/.dast-ai/traffic.db` (SQLite, mode 600,
oldest rows pruned past 200,000). Search past runs with Traffic > History > More > Search past runs,
or `GET /api/history/archive/search?q=...`. `DAST_TRAFFIC_DB=0` turns it off.

## Out-of-band callbacks

Blind checks (SSRF, XXE, command injection, deserialization) need a callback server.
Choose it in Settings > AI & models > Callbacks:

| Backend | Use |
|---|---|
| `local` (default) | a listener on this machine; the target must be able to reach it |
| `interactsh` | an interactsh server; empty URL means the public servers, a third party |

`INTERACTSH_SERVER` and `INTERACTSH_TOKEN` prefill that setting but never enable it. The
Test > Interactions view and the `oob_generate` tool always use interactsh:
`INTERACTSH_SERVER` first, then the public servers.

### When the caller chooses the backend

Some requests name the server the application talks to: `/r/<id>@<host>`, a `keyServer`
parameter. The SSRF agent puts a server of its own there, answers in place of the real one
(JSON or SOAP), and checks whether the application fetches the URL in that answer, including
`file://` and loopback addresses.

By default that server listens on loopback, so it works only when the target runs on this
machine. For any other target set `OOB_RESPONDER_HOST` (an address the target reaches),
`OOB_RESPONDER_BIND` and `OOB_RESPONDER_PORT`. Without them the scan only notes the value, or
proves the contact through interactsh when that backend is selected.

To do it by hand, with the copilot or over MCP: `find_backend_selectors`, `responder_set`,
`send_request`, `responder_poll`. `responder_set` accepts `steps`, which change the URL after a
number of requests or seconds, for an application that checks a URL once and fetches it later.
A product with its own format can add a responder with `register_protocol` in
`dast/scanners/mock_upstream.py`.

## Checks that are off by default

| Check | Turn it on | Why it is off |
|---|---|---|
| Sign-in forms | Settings > AI & Models > Test sign-in forms | Every probe is a sign-in attempt. The user name is tested with the captured password; at most a few wrong passwords are sent for the captured user. An application that allows one session per user may sign you out. Single sign-on routes are never tested. |
| Same flaw on similar endpoints | Settings > AI & Models > After a proven finding... | Sends more requests |
| Vulnerable JavaScript libraries | Plugins > `vulnerable-components` | Sends library names and versions to osv.dev |

When a sign-in form is skipped, the log says so. Skipped means not tested, not safe.

## Match and replace

Settings > Scope & Rules > Match & Replace rewrites requests and responses. Rules are
saved in `~/.dast-ai/proxy-settings.json`.

| Field | Values |
|---|---|
| `type` | `header`, `body`, `url`, `hmac` |
| `scope` | `request`, `response`, `both` |
| matchers | `methods`, `host` (exact or `*.example.com`), `url_regex`, `status` (responses only) |

An `hmac` rule re-signs a request after every other rule and your own edits, so apps that
verify a body signature accept the tampered request. It applies to requests only.
`match` is the signature header, `replace` the signed message (default `{body}`;
placeholders `{method}`, `{path}`, `{query}`, `{body}`, `{header:NAME}`).

```bash
curl -s http://127.0.0.1:8088/api/settings/match-replace -H 'Content-Type: application/json' \
  -d '{"type": "hmac", "scope": "request", "host": "api.example.com", "match": "X-Signature",
       "replace": "{method}\n{path}\n{body}", "hmac_key": "secret", "hmac_alg": "sha256",
       "hmac_encoding": "hex"}'
```

`hmac_alg`: `sha256`, `sha1`, `sha512`. `hmac_encoding`: `hex`, `base64`. `hmac_prefix`
(up to 32 characters) goes before the digest. The key is never shown back.

## MCP server

`dast-ai mcp` serves Frieren's tools over stdio to an AI client. Start the proxy first,
then register it in the client:

```json
{
  "mcpServers": {
    "frieren": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/frieren-dast-ai", "dast-ai", "mcp",
               "--proxy-port", "8080", "--dashboard-port", "8088"]
    }
  }
}
```

Out-of-scope requests wait for approval in the dashboard. Tool list:
[REFERENCE](REFERENCE.md#mcp-tools).

## Validate a report

Replays the findings of a written report against a live target. No proxy needed.

```bash
make validate REPORT=report.md TARGET=https://app.example.com BROWSE=1
```

| Variable | Does |
|---|---|
| `BROWSE=1`, `COOKIE="name=value"`, `AUTH_URL=` + `USERNAME=` + `PASSWORD=` | how to authenticate |
| `ONLY="idor xss"` | limit the attack types |
| `SOURCE=` + `GITLAB_TOKEN=` | source code for context (path or GitLab URL) |
| `OUTPUT=`, `CONFIDENCE=`, `LOGIN_TIMEOUT=` | JSON output file, validator threshold, login wait |
