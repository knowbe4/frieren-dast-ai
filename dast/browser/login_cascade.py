"""Adaptive login: try the deterministic heuristic first, escalate to the LLM only
if it fails.

In a real login attempt we always try the cheap, token-free path first -
``AgentBrowser.login()`` with its fixed selector lists and two-step/SSO/MFA
handling. Only when that cannot reach an authenticated state do we hand control to
the model, which reads a page snapshot and drives the browser primitives
(fill/click/wait/navigate) one action at a time - the way a human adapts when a
form does not look like the common case (odd field names, a custom submit control,
an extra consent click).

The LLM step is injected as a ``decide`` callable so the cascade mechanics are
unit-testable without a model (a scripted decider stands in for the LLM); the
default decider (``make_llm_decider``) routes through ``bedrock_client`` with a
schema-forced action and prompt-injection fencing.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional
from urllib.parse import urlparse

from dast.browser.login_strategies.base import (
    _MAX_LLM_STEPS,
    AuthDecider,
    LoginContext,
    LoginResult,
)
from dast.browser.login_strategies.llm import (
    _apply_action,  # noqa: F401 — re-exported; the scope test imports it from this module
    make_llm_decider,  # noqa: F401 — re-exported; evals/tools import it from this module
)
from dast.browser.login_strategies.registry import ordered_strategies
from dast.session.account_state import AuthProbeConfig
from dast.utils.logger import get_logger

logger = get_logger(__name__)

# The cascade's result type is the shared LoginResult (promoted from the old
# LoginCascadeResult); the alias keeps every `from ... import LoginCascadeResult` caller working.
LoginCascadeResult = LoginResult


def _journal(url: str, outcome: str, **fields: str) -> None:
    """Record a login outcome to the per-host journal (~/.dast-ai). Best-effort: a
    journal error must never break a login."""
    try:
        from dast.session import login_journal
        login_journal.record(url, outcome, **fields)
    except Exception as exc:  # noqa: BLE001 — journaling is non-critical
        logger.debug("adaptive_login: journal write failed", error=str(exc)[:120])


def _should_journal_success(result: "LoginResult", verified: Optional[bool]) -> bool:
    """Whether a strategy's ``ok=True`` should be LEARNED as this host's winner.

    The journal reorders a learned winner to the FRONT of every future cascade, so a
    FALSE success poisons every later login (llm got journaled, then ran before the
    form/spa_api strategies that actually POST credentials — every later login a no-op).
    Refuse to journal when:

    * the structural probe POSITIVELY CONTRADICTS the win (``verified is False``); or
    * it is a NO-OP win with no positive confirmation — zero actions AND zero llm_steps
      AND the engine is ``llm``/``none`` (the engines that decide ``ok`` from the URL and
      can report a no-op). A probe-unconfigured win (``verified is None``) is otherwise
      still learned (legacy fail-open), but only when it did real login work; the form
      strategy's reach-based wins (engine ``deterministic``) are unaffected.
    """
    if verified is False:
        return False
    noop = not result.actions and result.llm_steps == 0
    if verified is not True and noop and result.engine in ("llm", "none"):
        return False
    return True


async def _verify_cascade_success(ctx: "LoginContext", result: "LoginResult") -> Optional[bool]:
    """Structural probe of a strategy-reported success (tri-state). The form/llm
    strategies decide ``ok`` from URL heuristics — a poisoned winner journaled as
    success gets reordered to the FRONT of every future cascade, so heuristic-only
    wins are verified before they are learned. Never raises; returns None (fail-open)
    when the probe cannot decide."""
    try:
        from dast.session.account_state import api_get_fetch, verify_authenticated
        cookies = await ctx.browser.export_cookies()
        verdict = await verify_authenticated(
            api_get_fetch(ctx.browser), base_url=ctx.url, probe=ctx.probe,
            session_cookies=cookies)
        return verdict.authenticated
    except Exception as exc:  # noqa: BLE001 — the probe is a guard, not a requirement
        logger.debug("adaptive_login: success verification skipped", error=str(exc)[:120])
        return None


async def adaptive_login(
    browser: Any,
    url: str,
    email: str,
    password: str,
    *,
    totp_secret: Optional[str] = None,
    decide: Optional[AuthDecider] = None,
    success_url_suffix: Optional[str] = None,
    max_llm_steps: int = _MAX_LLM_STEPS,
    in_scope: Optional[Callable[[str], bool]] = None,
    store: Optional[Any] = None,
    session: Optional[Any] = None,
    saved_session: Optional[Dict[str, Any]] = None,
    probe: Optional[AuthProbeConfig] = None,
) -> LoginCascadeResult:
    """Log in by driving the registered login strategies in order (deterministic form ->
    SPA JSON-API -> LLM by default), stopping at the first success or a terminal human wall
    (MFA/CAPTCHA).

    ``probe`` carries the login profile's session-probe expectations (dast/session/
    account_state.AuthProbeConfig) so success-shaped responses get structurally confirmed
    instead of being taken at face value.

    Returns a :class:`LoginCascadeResult` recording which engine succeeded and the actions the
    LLM took (if any). Never raises - failures degrade to ok=False.
    """
    ctx = LoginContext(
        browser, url, email, password,
        totp_secret=totp_secret,
        success_url_suffix=success_url_suffix, in_scope=in_scope,
        store=store, session=session, decide=decide, max_llm_steps=max_llm_steps,
        saved_session=saved_session, probe=probe,
    )
    host = urlparse(url).hostname
    last = LoginResult(ok=False, engine="none", url=url, error="login not completed")
    for strategy in ordered_strategies(host):
        if not await strategy.can_attempt(ctx):
            continue
        result = await strategy.attempt(ctx)
        ctx.prior.append(result)
        last = result
        # spa_api self-journals (only it knows the endpoint/body-shape); the driver journals
        # the others. An intermediate non-terminal failure is NOT journaled — only a success,
        # a terminal MFA wall, or (below) the final fall-through outcome is.
        if strategy.name != "spa_api":
            if result.ok:
                # Journal only confirmable wins: a heuristic win the structural probe
                # CONTRADICTS, or a NO-OP win with no positive confirmation, must not be
                # learned as this host's winner (it gets reordered to the front of every
                # future cascade).
                verified = await _verify_cascade_success(ctx, result)
                if _should_journal_success(result, verified):
                    fields = {"strategy": result.engine, "success_url": result.url}
                    if verified is True:
                        fields["verified"] = "1"
                    _journal(url, "success", **fields)
                else:
                    reason = ("login heuristic contradicted by structural session probe"
                              if verified is False else
                              "login reported success with no action and no positive "
                              "session confirmation")
                    _journal(url, "error", strategy=result.engine, reason=reason)
                    logger.info("adaptive_login: win not journaled as success",
                                strategy=result.engine, url=url, verified=verified)
            elif result.terminal:
                _journal(url, "error", strategy=result.engine,
                         reason=result.error or "login not completed")
        if result.ok or result.terminal:
            return result

    if last.engine != "spa_api":  # spa_api already journaled its own terminal outcome
        _journal(url, "error", strategy=last.engine,
                 reason=last.error or "login not completed")
    return last


__all__ = ["adaptive_login", "make_llm_decider", "LoginCascadeResult", "AuthDecider"]
