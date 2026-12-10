# Frieren DAST-AI Plugin Guide

Plugins run after every in-scope request/response is recorded by the proxy. They can
inspect traffic, extract data, and attach findings that appear in the dashboard.

## Quick start

1. Copy `dast/plugins/hello_world.py` to `~/.dast-ai/plugins/my_plugin.py`
2. Rename the class and fill in the metadata
3. Restart the proxy — your plugin appears in the **Plugins** tab

## Minimal example

```python
from dast.proxy.plugin_base import ProxyPlugin

class MyPlugin(ProxyPlugin):
    name        = "my-plugin"
    description = "What this plugin does"
    version     = "1.0.0"
    author      = "Your name"
    enabled     = True

    async def on_entry(self, entry, store) -> None:
        # entry.method, entry.url, entry.path, entry.host
        # entry.request_headers, entry.request_body
        # entry.response_status, entry.response_headers, entry.response_body
        # entry.content_type, entry.duration_ms, entry.source ("proxy" | "crawler" | "agent" | "copilot" | ...;
        # see SYNTHETIC_SOURCES in dast/proxy/plugin_base.py)

        if "interesting" in (entry.response_body or b"").decode("utf-8", errors="replace"):
            store.add_finding(
                entry.id,
                {
                    "title": "Interesting keyword found",
                    "severity": "low",           # critical | high | medium | low | informational
                    "attack_type": "my-plugin",
                    "confidence": 0.8,           # 0.0 – 1.0
                    "evidence": "Found 'interesting' in response body",
                    "confirmed": False,
                },
                "safe",                          # "vulnerable" | "safe" | "error"
            )
```

## Lifecycle hooks

| Method | When called |
|--------|-------------|
| `async setup()` | Once at proxy start, only for plugins enabled at that time |
| `on_entry(entry, store)` | After every in-scope request/response pair |
| `on_active_probe(entry, store, client)` | For each in-scope entry queued for active scanning; only when `active = True`. Send requests with `client` and register them with `store.record_plugin_request(...)` |
| `teardown()` | Once at proxy stop |

## File locations

| Location | Purpose |
|----------|---------|
| `dast/plugins/` | Built-in plugins (shipped with Frieren DAST-AI) |
| `~/.dast-ai/plugins/` | Your custom plugins (not overwritten on update) |

## Tips

- Files starting with `_` are ignored
- Multiple plugin classes per file are supported
- `enabled = False` loads the plugin but leaves it off by default. Toggling it on in the dashboard does not call `setup()` and is not saved across restarts
- Plugins run asynchronously — use `await` freely, but catch your own exceptions
- Do not store large amounts of data on `self` — the plugin instance lives for the whole session
