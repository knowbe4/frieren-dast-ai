# Reference

## CLI commands

| Command | Does |
|---|---|
| `dast-ai proxy` | proxy and dashboard; options: `--proxy-port`, `--proxy-host`, `--dashboard-port`, `--auth-url`, `--username`, `--password`, `--workers`, `--attack-types`, `--authorized` |
| `dast-ai proxy-env` | print variables that route CLI tools through the proxy |
| `dast-ai schedule list\|add\|remove\|enable` | recurring autonomous runs |
| `dast-ai mcp` | MCP server over stdio for a running proxy |
| `dast-ai scan`, `browse`, `attack`, `verify` | legacy standalone pipeline, not kept in step with the proxy |

Run any of them with `uv run`, and `--help` for the options. `make help` lists the make
targets.

## Agents (44)

Registered in `dast/agents/__init__.py`. Deterministic selection and, when enabled, the
LLM planner choose which run for each endpoint.

| Attack type | Module | Checks |
|---|---|---|
| `auth_bypass` | `auth_agent` | auth header stripping and header-based bypasses |
| `authz_ladder` | `authz_ladder_agent` | lower-privilege named sessions replayed on privileged URLs |
| `bfla` | `bfla_agent` | function-level authorization on admin surfaces, GET/HEAD only |
| `blazor` | `blazor_agent` | Blazor WASM files, settings leaks, SignalR hubs |
| `business_logic` | `business_logic_agent` | numeric boundaries, workflow bypass, mass assignment |
| `cache_deception` | `cache_deception_agent` | authenticated content served from a cacheable path |
| `cache_poisoning` | `cache_poisoning_agent` | unkeyed headers reflected in cacheable responses |
| `cmdi` | `cmdi_agent` | OS command injection: output, time-based, errors |
| `cors` | `cors_agent` | reflected Origin with credentials, `Origin: null` |
| `cross_session_idor` | `cross_session_idor_agent` | session A requests replayed with session B |
| `csrf` | `csrf_agent` | token removal, token swap, cross-origin Origin |
| `cswsh` | `cswsh_agent` | cross-site WebSocket hijacking |
| `deserialization` | `deserialization_agent` | insecure deserialization sinks, URLDNS callback |
| `discovery` | `discovery_agent` | CRLF injection, TRACE/TRACK |
| `dom_clobbering` | `dom_clobbering_agent` | page scripts that take a URL from a global an HTML element can replace, proven in a browser |
| `graphql_abuse` | `graphql_abuse_agent` | introspection, alias overload, batching, GET queries |
| `graphql_idor` | `graphql_agent` | object IDs in GraphQL variables |
| `host_header` | `host_header_agent` | Host / X-Forwarded-Host injection, reset poisoning |
| `hpp` | `hpp_agent` | duplicated security-relevant parameters |
| `http2` | `http2_agent` | HTTP/2 support and CL/DATA desync |
| `idor` | `idor_agent` | object references in query, body, GraphQL, path |
| `jwt` | `jwt_agent` | alg none, weak secrets, claim escalation, kid, key confusion |
| `ldap` | `ldap_agent` | LDAP filter injection, proven by filter logic or a syntax error |
| `lfi` | `file_read_agent` | path traversal, LFI, PHP wrappers |
| `llm_injection` | `llm_injection_agent` | prompt injection, jailbreak, system prompt leaks |
| `mfa_bypass` | `mfa_agent` | OTP rate limits, OTP reuse, parameter removal |
| `nosql` | `nosql_agent` | MongoDB operators, `$where` injection |
| `oauth` | `oauth_agent` | redirect_uri takeover, state, PKCE, code reuse |
| `open_redirect` | `open_redirect_agent` | redirects to attacker hosts |
| `password_reset` | `password_reset_agent` | reset token validation and binding |
| `prototype_pollution` | `prototype_pollution_agent` | `__proto__` and `constructor.prototype` |
| `race_condition` | `race_condition_agent` | concurrent replay and outcome diffing |
| `rate_limit_trust` | `rate_limit_trust_agent` | X-Forwarded-For trust, path normalization |
| `request_smuggling` | `smuggling_agent` | CL.TE / TE.CL desync |
| `sensitive_data` | `secrets_agent` | keys, tokens, private keys, PII in responses |
| `sqli` | `sqli_agent` | error, boolean and time-based SQL injection |
| `ssrf` | `ssrf_agent` | OOB callbacks, internal and metadata targets, redirect chains, `file://` reads, loopback ports, backends named by the caller |
| `ssti` | `ssti_agent` | template injection with engine fingerprinting |
| `subdomain_takeover` | `subdomain_takeover_agent` | DNS aliases to a provider or domain where the name is free, never claimed |
| `type_juggling` | `type_juggling_agent` | `true`, `0` or a list accepted in place of a password, code or signature |
| `ws_injection` | `ws_injection_agent` | SQLi and XSS in WebSocket JSON messages |
| `xpath` | `xpath_agent` | XPath injection, proven by query logic or a syntax error |
| `xss` | `xss_agent` | reflected, stored, DOM XSS, browser-confirmed |
| `xxe` | `xxe_agent` | XML external entities: file read, OOB, SSRF |

## Passive rules and payloads

91 YAML rules in `dast/passive_rules/` run on every response; a new rule needs only a new
YAML file. Seed payloads live in `dast/payloads/*.yaml`. `make check` prints both counts.

The `vulnerable-components` plugin compares JavaScript library versions with the public OSV
database. It is off by default because it sends library names and versions to osv.dev; turn
it on under Plugins.

## MCP tools

`dast-ai mcp` serves 77 tools, each with its own JSON schema.

| Group | Tools |
|---|---|
| Requests | `send_request`, `test_unauth`, `diff_responses`, `extract_response`, `verify_reflection`, `validate_chain`, `match_replace`, `upload_to_presigned_url`, `race_condition_probe` |
| Browser | `browser_navigate`, `browser_snapshot`, `browser_fill`, `browser_click`, `browser_extract`, `browser_wait_for`, `browser_fetch`, `browser_login`, `browser_login_adaptive`, `crawl`, `explore` |
| Auth and sessions | `activate_login_profile`, `list_login_profiles`, `list_login_sessions`, `save_login_session`, `get_bearer_token`, `get_app_token`, `prime_session`, `token_inventory`, `get_transport_capability`, `record_transport_capability` |
| Recon | `get_history`, `find_backend_selectors`, `content_discovery`, `param_mining`, `import_scan_output` |
| Probes | `sqli_probe`, `xss_probe`, `idor_probe`, `authz_differential_probe`, `run_multiuser_idor`, `prototype_pollution_probe`, `web_cache_deception_probe` |
| GraphQL | `graphql_introspect`, `graphql_type_info`, `graphql_find_sensitive`, `graphql_fuzz`, `graphql_sweep`, `graphql_scope_probe`, `graphql_mutation_probe` |
| Scans | `run_scan`, `scan_surface`, `dispatch_agents`, `attack_finding`, `invent_chain` |
| Findings and knowledge | `get_playbook`, `get_findings`, `record_finding`, `record_app_knowledge`, `record_coverage`, `triage_report` |
| Source code | `code_list`, `code_search`, `code_file`, `code_lookup_path` |
| Out-of-band | `oob_generate`, `oob_poll`, `responder_set`, `responder_poll`, `responder_stop` |
| Encoding | `url_encode`, `url_decode`, `base64_encode`, `base64_decode`, `html_encode`, `html_decode` |
| Copilot | `copilot_ask`, `resume_copilot_session` |

## Dashboard tabs

| Tab | Holds |
|---|---|
| Dashboard | request and finding counts, agent status, engine metrics |
| Findings | all findings, false positives |
| Copilot | the interactive and autonomous copilot |
| Proxy | HTTP history, Intercept, Site map, WebSockets |
| Discovery | Manual Browse (with multi-user testing), Crawl, Content Discovery, Logins |
| Repeater | edit and resend requests |
| Intruder | payload-position fuzzing |
| Scan | scan queue: pending, running, completed |
| GraphQL | Schema Explorer, Fuzzer |
| Plugins | enable or disable plugins |
| Logs | recent system events |
| Settings | AI & Models (provider, models, scan engine, budgets, OOB); Scope & Rules (scope, testing hours, bypass, match and replace, setup) |
| Extras | Code, FedRAMP, Interactions, Decoder, JWT |
