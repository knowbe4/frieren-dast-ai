"""
Login-profile persistence — one JSON file per profile under ~/.dast-ai/profiles/.

File name: <slug>.json (see profiles/crypto.profiles_dir()). Secrets inside are
encrypted; everything here is plain file IO plus (de)serialization via the model.
Reads and deletes never raise to the caller — failures (including an unsafe slug)
are logged or surfaced as None/False; save_profile raises.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from pathlib import Path
from typing import List, Optional

from dast.profiles.crypto import profiles_dir
from dast.profiles.models import LoginProfile, host_from_url, slugify
from dast.utils.logger import get_logger

logger = get_logger(__name__)


# Exactly what slugify() can produce: word characters (Unicode, as in slugify) and
# hyphens, 1-60 chars. Excludes "/", "\\", ".", NUL and whitespace, so a slug can
# never name a path outside profiles_dir() or a hidden/tmp file in it.
_SLUG_RE = re.compile(r"[\w-]{1,60}")


def is_valid_slug(slug: object) -> bool:
    """True when ``slug`` is safe to use as a profile file name."""
    return isinstance(slug, str) and _SLUG_RE.fullmatch(slug) is not None


def _path_for(slug: str) -> Path:
    """The profile file for ``slug``. Raises ValueError for an unsafe slug.

    Every store operation builds its path here, so this is the single place a
    caller-supplied slug (API body, URL path, copilot tool argument) is checked."""
    if not is_valid_slug(slug):
        raise ValueError("invalid profile slug")
    base = os.path.abspath(profiles_dir())
    path = os.path.normpath(os.path.join(base, f"{slug}.json"))
    # Normalise, then prefix-check: the containment idiom static analysis recognises.
    if not path.startswith(base + os.sep):
        raise ValueError("invalid profile slug")
    if os.path.dirname(path) != base:
        raise ValueError("invalid profile slug")
    return Path(path)


def save_profile(profile: LoginProfile) -> LoginProfile:
    """Persist a profile (assigning a slug if missing) and return it.

    The write is ATOMIC (tmp file + os.replace): a crash mid-write used to leave a
    truncated <slug>.json that load_profile/list_profiles silently skipped — a lost
    profile with no trace. Raises ValueError (before touching the disk) when the
    slug is not a safe file name; see is_valid_slug."""
    if not profile.slug:
        profile.slug = slugify(profile.name)
    profile.updated_at = time.time()
    path = _path_for(profile.slug)
    payload = json.dumps(profile.to_storage_dict(), indent=2)
    profiles_dir().mkdir(parents=True, exist_ok=True)
    # prefix from the checked path (its stem IS the slug), not from profile.slug.
    fd, tmp_name = tempfile.mkstemp(dir=str(profiles_dir()), prefix=f".{path.stem}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    logger.info("login profile saved", slug=profile.slug, host_pattern=profile.host_pattern)
    return profile


def load_profile(slug: str) -> Optional[LoginProfile]:
    try:
        path = _path_for(slug)
    except ValueError:
        return None
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text())
        return LoginProfile.from_storage_dict(data)
    except Exception as exc:
        logger.error("could not load login profile", slug=slug, error=str(exc))
        return None


def list_profiles() -> List[LoginProfile]:
    """Return all profiles, newest first. Skips unreadable files with a log."""
    result: List[LoginProfile] = []
    for f in profiles_dir().glob("*.json"):
        try:
            result.append(LoginProfile.from_storage_dict(json.loads(f.read_text())))
        except Exception as exc:
            logger.warning("skipping unreadable login profile", file=f.name, error=str(exc))
    return sorted(result, key=lambda p: p.updated_at, reverse=True)


def delete_profile(slug: str) -> bool:
    try:
        path = _path_for(slug)
    except ValueError:
        return False
    if path.exists():
        path.unlink()
        logger.info("login profile deleted", slug=slug)
        return True
    return False


def resolve_for_host(host_or_url: str) -> Optional[LoginProfile]:
    """Find the profile governing a host (or URL). Returns None if none matches.

    On multiple matches, prefer the most specific host_pattern (longest wins),
    so "*.stg.example.com" beats a broad "example.com".
    """
    host = host_from_url(host_or_url) or (host_or_url or "").lower().strip()
    if not host:
        return None
    matches = [p for p in list_profiles() if p.matches_host(host)]
    if not matches:
        return None
    return max(matches, key=lambda p: len(p.host_pattern))
