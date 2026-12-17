"""
The one place that decides how Frieren launches Chromium.

Every browser Frieren opens renders pages written by the target, which is
untrusted by definition. Two launch flags work against that:

* ``--no-sandbox`` switches off the Chromium renderer sandbox, so a renderer
  bug becomes code execution as the user running the scan. Playwright passes
  this flag by default (``chromium_sandbox=False``), so every launch has to
  opt back in; that is what :func:`launch_chromium` does.
* ``--ignore-certificate-errors`` disables certificate validation for the
  whole browser process. The interception design does need validation relaxed
  for the proxy's own CA, but the context-level ``ignore_https_errors`` already
  does that and is scoped to one BrowserContext, so the process-wide flag is
  dropped.

Trusting only the proxy CA with ``--ignore-certificate-errors-spki-list`` was
tried and does not work with Playwright's Chromium: a chain signed by the
listed CA is still rejected. So whether a context sets ``ignore_https_errors``
stays a per-context decision: a context that goes through the interception
proxy needs it, because the proxy re-signs every certificate with its own CA.

Set ``DAST_CHROMIUM_NO_SANDBOX=1`` to launch without the sandbox. It is meant
for containers that cannot start a sandboxed Chromium (running as root, or
without user namespaces). Nothing falls back to it automatically.
"""

from __future__ import annotations

import os
from typing import Any, List

from dast.utils.logger import get_logger

logger = get_logger(__name__)

SANDBOX_OPT_OUT_ENV = "DAST_CHROMIUM_NO_SANDBOX"

# Never passed to Chromium, whatever the caller asks for. See the module docstring.
_REJECTED_FLAGS = frozenset({"--no-sandbox", "--ignore-certificate-errors"})

_TRUTHY = frozenset({"1", "true", "yes", "on"})

_SANDBOX_HINT = (
    "Chromium could not start with its sandbox enabled. This is expected in a "
    "container that runs as root or has no user namespaces; set "
    f"{SANDBOX_OPT_OUT_ENV}=1 to launch Chromium without the sandbox."
)


def chromium_sandbox_enabled() -> bool:
    """True unless the operator opted out through the environment."""
    return os.environ.get(SANDBOX_OPT_OUT_ENV, "").strip().lower() not in _TRUTHY


def chromium_launch_args(*args: str) -> List[str]:
    """Return ``args`` minus the flags this module refuses to pass."""
    kept = [arg for arg in args if arg not in _REJECTED_FLAGS]
    dropped = sorted(set(args) - set(kept))
    if dropped:
        logger.warning("Dropped a Chromium launch flag that weakens the browser", flags=dropped)
    return kept


async def launch_chromium(chromium: Any, **kwargs: Any) -> Any:
    """``chromium.launch(**kwargs)`` with the sandbox on and the weak flags removed.

    ``chromium`` is a Playwright ``BrowserType`` (``playwright.chromium``), taken as an
    argument so tests can pass a stand-in. Raises whatever Playwright raises; a
    sandbox-related failure is logged with the opt-out instruction first, never
    retried without the sandbox.
    """
    kwargs["args"] = chromium_launch_args(*(kwargs.pop("args", None) or ()))
    sandbox = chromium_sandbox_enabled()
    kwargs.setdefault("chromium_sandbox", sandbox)
    try:
        return await chromium.launch(**kwargs)
    except Exception as exc:
        if sandbox:
            logger.error(_SANDBOX_HINT, error=str(exc))
        raise
