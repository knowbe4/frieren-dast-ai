"""
Login-profile routes — manage encrypted per-site login profiles (Discovery > Logins).

  GET    /api/profiles                          list profiles (redacted — no secrets)
  GET    /api/profiles/{slug}                   one profile (redacted)
  POST   /api/profiles                          create/update a profile
  DELETE /api/profiles/{slug}                   delete a profile
  POST   /api/profiles/{slug}/session-import    import an active session (no login)
  POST   /api/profiles/{slug}/activate          load the saved session into the live store
  POST   /api/profiles/{slug}/capture-from-proxy  snapshot live proxy jar into the profile
  POST   /api/profiles/quick-capture            create profile + capture session in one step

Secrets are never returned by any route — only ``*_set`` booleans (mirrors the
key-masking convention of GET /api/scan-config). All persistence goes through
dast.profiles.store; encryption is handled there.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from dast.profiles import crypto, session_import
from dast.profiles.models import Credential, LoginProfile, slugify
from dast.profiles.store import (
    delete_profile,
    is_valid_slug,
    list_profiles,
    load_profile,
    save_profile,
)
from dast.proxy.api.context import DashboardContext
from dast.utils.logger import get_logger

logger = get_logger(__name__)


class CredentialIn(BaseModel):
    label: str = "default"
    username: str = ""
    secret: Optional[str] = None  # None = leave existing secret unchanged on update
    totp_secret: Optional[str] = None  # None = leave existing TOTP seed unchanged on update


class ProfileIn(BaseModel):
    slug: Optional[str] = None
    name: str
    host_pattern: str = ""
    auth_url: str = ""
    credentials: List[CredentialIn] = []
    selector_overrides: Dict[str, str] = {}
    privilege_level: str = ""
    test_account: bool = False  # disposable test account — required to arm a TOTP seed
    # Per-profile opt-in: on an AI safety refusal, retry the copilot decision with downgrade_model
    # (default claude-opus-4-6). Off by default; NOT global. Only honored under --authorized.
    allow_model_downgrade: bool = False
    downgrade_model: str = ""
    # Optional session-probe config (see LoginProfile): when set, login success is
    # confirmed by fetching this endpoint with the fresh session.
    probe_url: str = ""
    probe_expect_json_path: str = ""
    probe_expect_cookie: str = ""


class SessionImportIn(BaseModel):
    target_url: str = ""
    storage_state_json: str = ""
    cookie_header: str = ""
    auth_token: str = ""


class QuickCaptureIn(BaseModel):
    name: str
    host: str
    privilege_level: str = ""


class CaptureFromProxyIn(BaseModel):
    host: str = ""  # optional override; derived from host_pattern if omitted


def _merge_credentials(
    incoming: List[CredentialIn], existing: List[Credential]
) -> List[Credential]:
    """Build the credential list, preserving a secret/TOTP seed when the client omits it.

    A credential's secret (or TOTP seed) is only overwritten when the request supplies a
    non-None value; sending null/omitting keeps the previously stored one (so the UI can
    round-trip a redacted profile without wiping passwords or seeds).
    """
    by_label = {c.label: c for c in existing}
    merged: List[Credential] = []
    for c in incoming:
        prior = by_label.get(c.label)
        secret = c.secret if c.secret is not None else (prior.secret if prior else "")
        totp = c.totp_secret if c.totp_secret is not None else (prior.totp_secret if prior else "")
        merged.append(Credential(label=c.label, username=c.username,
                                 secret=secret or "", totp_secret=totp or ""))
    return merged


def make_router(ctx: DashboardContext) -> APIRouter:
    router = APIRouter()

    @router.get("/api/profiles")
    async def list_all() -> dict:
        return {
            "crypto_available": crypto.is_available(),
            # A wrong/rotated DAST_PROFILES_KEY or tampered file makes every secret
            # decrypt to "" silently — surface it instead of hiding it.
            "secrets_unreadable": crypto.secrets_unreadable(),
            "crypto_failures": crypto.decrypt_failure_stats(),
            "profiles": [p.to_public_dict() for p in list_profiles()],
        }

    @router.get("/api/profiles/detected-hosts")
    async def detected_hosts() -> dict:
        """Return hosts that currently have cookies in the proxy jar.
        Used by Quick Capture to surface sessions the operator has already browsed."""
        if ctx.store is None:
            return {"hosts": []}
        try:
            hosts = ctx.store.get_cookie_hosts()
        except Exception as exc:
            logger.warning("detected-hosts: store lookup failed", error=str(exc))
            return {"hosts": []}
        return {"hosts": sorted(hosts)}

    @router.get("/api/profiles/{slug}")
    async def get_one(slug: str) -> dict:
        profile = load_profile(slug)
        if profile is None:
            return JSONResponse({"error": "profile not found"}, status_code=404)
        return profile.to_public_dict()

    @router.post("/api/profiles")
    async def create_or_update(req: ProfileIn) -> dict:
        if not req.name.strip():
            return JSONResponse({"error": "name is required"}, status_code=400)
        slug = req.slug or slugify(req.name)
        if not is_valid_slug(slug):
            return JSONResponse(
                {"error": "invalid slug: use 1-60 letters, digits, '_' or '-'"},
                status_code=400,
            )
        # Slug-collision guard: when the caller did NOT pin a slug, a derived slug that
        # already belongs to a DIFFERENTLY-NAMED profile used to silently overwrite it
        # ("Staging App" vs "staging/app" both slug to "staging-app"). An explicit
        # req.slug stays an intentional update.
        existing = load_profile(slug)
        if existing is not None and not req.slug and existing.name != req.name:
            return JSONResponse(
                {"error": f"slug '{slug}' already belongs to profile '{existing.name}'; "
                          f"choose a different name or pass slug explicitly to update it"},
                status_code=409,
            )
        # Reject an obviously-malformed TOTP seed up front (empty/None is fine — it
        # means "no seed" / "leave unchanged"). Keeps a bad base32 out of the store.
        from dast.profiles import totp as _totp
        for c in req.credentials:
            if c.totp_secret and not _totp.is_valid_secret(c.totp_secret):
                return JSONResponse(
                    {"error": f"credential '{c.label}' has an invalid TOTP (base32) seed"},
                    status_code=400,
                )
        profile = existing or LoginProfile(slug=slug, name=req.name)
        profile.name = req.name
        profile.host_pattern = req.host_pattern
        profile.auth_url = req.auth_url
        profile.selector_overrides = dict(req.selector_overrides)
        profile.credentials = _merge_credentials(
            req.credentials, existing.credentials if existing else []
        )
        profile.privilege_level = req.privilege_level
        profile.test_account = req.test_account
        profile.allow_model_downgrade = bool(req.allow_model_downgrade)
        profile.downgrade_model = req.downgrade_model
        profile.probe_url = req.probe_url.strip()
        profile.probe_expect_json_path = req.probe_expect_json_path.strip()
        profile.probe_expect_cookie = req.probe_expect_cookie.strip()
        try:
            save_profile(profile)
        except Exception as exc:
            logger.error("profile save failed", slug=slug, error=str(exc))
            return JSONResponse({"error": f"save failed: {exc}"}, status_code=500)
        return profile.to_public_dict()

    @router.delete("/api/profiles/{slug}")
    async def remove(slug: str) -> dict:
        return {"deleted": delete_profile(slug)}

    @router.post("/api/profiles/{slug}/session-import")
    async def import_session(slug: str, req: SessionImportIn) -> dict:
        profile = load_profile(slug)
        if profile is None:
            return JSONResponse({"error": "profile not found"}, status_code=404)
        imported = session_import.build_session(
            target_url=req.target_url or profile.auth_url,
            storage_state_json=req.storage_state_json,
            cookie_header=req.cookie_header,
            auth_token=req.auth_token,
        )
        if imported.is_empty:
            return JSONResponse(
                {"error": "no cookies or auth token found in the supplied session"},
                status_code=400,
            )
        # Fold auth headers into the stored storage_state origins so activate can
        # reapply them; keep the session on the profile (encrypted at rest).
        state: Dict[str, Any] = dict(imported.storage_state)
        if imported.auth_headers:
            state["_auth_headers"] = imported.auth_headers
        profile.saved_session = state
        save_profile(profile)
        logger.info("session imported to profile", slug=slug, cookies=len(imported.cookies))
        return profile.to_public_dict()

    @router.post("/api/profiles/{slug}/activate")
    async def activate(slug: str) -> dict:
        profile = load_profile(slug)
        if profile is None:
            return JSONResponse({"error": "profile not found"}, status_code=404)
        if not profile.saved_session:
            return JSONResponse(
                {"error": "profile has no saved session; import or record one first"},
                status_code=400,
            )
        cookies = list(profile.saved_session.get("cookies", []))
        auth_headers = dict(profile.saved_session.get("_auth_headers", {}))
        ctx.store.save_named_session_from_playwright(
            name=profile.slug, role=profile.session_role, playwright_cookies=cookies,
            auth_headers=auth_headers,
        )
        imported = ctx.store.import_playwright_cookies(cookies)
        logger.info("login profile activated", slug=slug, cookies=imported)
        # A fresh session just landed — the re-auth breaker's premise (credentials
        # stale) no longer holds, so re-arm automatic re-auth.
        from dast.proxy.api.session_state_routes import reset_refresh_breaker
        reset_refresh_breaker(ctx, f"profile '{slug}' activated")
        return {"activated": True, "cookies_imported": imported, "named_session": profile.slug}

    @router.post("/api/profiles/{slug}/capture-from-proxy")
    async def capture_from_proxy(slug: str, req: CaptureFromProxyIn) -> dict:
        """Snapshot the freshest live session into the profile's saved_session.

        Reads the cookies (and auth headers) that most recently transited the proxy
        for the profile's host and saves them as the profile's session — no browser
        or login needed, just browse through Frieren's proxy first. The cookies come
        from the newest matching proxy-history request (sibling-subdomain aware, so
        an SSO callback on a sibling host still counts), falling back to the in-memory
        cookie jar — the jar alone is not reliably refreshed from SSO-callback
        Set-Cookie responses and would capture pre-auth / stale cookies."""
        profile = load_profile(slug)
        if profile is None:
            return JSONResponse({"error": "profile not found"}, status_code=404)
        host = (req.host or "").strip().lower()
        if not host:
            # Derive from host_pattern: strip leading "*."
            pat = (profile.host_pattern or "").strip().lower()
            host = pat.lstrip("*.") if pat else ""
        if not host:
            return JSONResponse(
                {"error": "provide a host or set host_pattern on the profile"},
                status_code=400,
            )
        jar_cookies = []
        try:
            from dast.proxy.auth_headers import freshest_cookies_for_host
            jar_cookies = freshest_cookies_for_host(ctx.store, host)
        except Exception as exc:
            logger.warning("capture-from-proxy: cookie lookup failed", slug=slug, host=host, error=str(exc))
        if not jar_cookies:
            return JSONResponse(
                {"error": f"no cookies found in proxy history/jar for {host}; browse the site first"},
                status_code=404,
            )
        # Build auth headers from recent proxy entries for the host
        auth_headers: Dict[str, str] = {}
        try:
            from dast.proxy.auth_headers import extract_auth_headers
            recent = ctx.store.entries_newest_first()[:100]
            auth_headers = extract_auth_headers(recent, host=host, exclude_sources=())
        except Exception as exc:
            logger.warning("capture-from-proxy: auth-header extract failed", slug=slug, error=str(exc))
        state: Dict[str, Any] = {"cookies": jar_cookies, "origins": []}
        if auth_headers:
            state["_auth_headers"] = auth_headers
        profile.saved_session = state
        import time as _time
        profile.updated_at = _time.time()
        save_profile(profile)
        logger.info("profile session captured from proxy jar", slug=slug, host=host,
                    cookies=len(jar_cookies), auth_headers=len(auth_headers))
        result = profile.to_public_dict()
        result["captured"] = {"host": host, "cookies": len(jar_cookies),
                              "auth_headers": len(auth_headers)}
        return result

    @router.post("/api/profiles/quick-capture")
    async def quick_capture(req: QuickCaptureIn) -> dict:
        """Create (or update) a named session profile and immediately capture the
        freshest live session cookies for the given host — all in one step.

        Typical flow: log in through the browser (with Frieren's proxy active),
        then call this with a name, host, and privilege level to save the session.
        Cookies come from the newest matching proxy-history request (not the raw
        in-memory jar, which may hold pre-auth / stale cookies after an SSO login)."""
        name = req.name.strip()
        host = req.host.strip().lower()
        if not name or not host:
            return JSONResponse({"error": "name and host are required"}, status_code=400)
        jar_cookies = []
        try:
            from dast.proxy.auth_headers import freshest_cookies_for_host
            jar_cookies = freshest_cookies_for_host(ctx.store, host)
        except Exception as exc:
            logger.warning("quick-capture: cookie lookup failed", host=host, error=str(exc))
        if not jar_cookies:
            return JSONResponse(
                {"error": f"no cookies found in proxy history/jar for {host}; browse the site first"},
                status_code=404,
            )
        auth_headers: Dict[str, str] = {}
        try:
            from dast.proxy.auth_headers import extract_auth_headers
            recent = ctx.store.entries_newest_first()[:100]
            auth_headers = extract_auth_headers(recent, host=host, exclude_sources=())
        except Exception as exc:
            logger.warning("quick-capture: auth-header extract failed", host=host, error=str(exc))
        slug = slugify(name)
        existing = load_profile(slug)
        if existing is not None and existing.name != name:
            return JSONResponse(
                {"error": f"slug '{slug}' already belongs to profile '{existing.name}'; "
                          f"choose a different name"},
                status_code=409,
            )
        profile = existing or LoginProfile(slug=slug, name=name)
        profile.name = name
        if not profile.host_pattern:
            profile.host_pattern = host
        profile.privilege_level = req.privilege_level
        state: Dict[str, Any] = {"cookies": jar_cookies, "origins": []}
        if auth_headers:
            state["_auth_headers"] = auth_headers
        profile.saved_session = state
        import time as _time
        profile.updated_at = _time.time()
        save_profile(profile)
        logger.info("quick-capture: profile created/updated", slug=slug, host=host,
                    privilege=req.privilege_level, cookies=len(jar_cookies))
        result = profile.to_public_dict()
        result["captured"] = {"host": host, "cookies": len(jar_cookies),
                              "auth_headers": len(auth_headers)}
        return result

    return router
