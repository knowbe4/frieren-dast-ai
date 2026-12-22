"""Owner-only files for secrets kept under ``~/.dast-ai``.

The proxy CA key and saved sessions (cookies, auth headers, captured bodies) must
not be readable by other local accounts, whatever the umask is. ``write_private``
never exposes the content through a wider mode, not even briefly: the bytes go to
an owner-only temporary file that then replaces the destination.
"""

from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path
from typing import Union

from dast.utils.logger import get_logger

logger = get_logger(__name__)

_FILE_MODE = 0o600
_DIR_MODE = 0o700


def ensure_private_dir(path: Path) -> None:
    """Create ``path`` (and parents) and restrict ``path`` itself to its owner."""
    path.mkdir(parents=True, exist_ok=True)
    _restrict(path, _DIR_MODE)


def write_private(path: Path, content: Union[str, bytes]) -> None:
    """Atomically write ``content`` to ``path`` with owner-only permissions."""
    data = content.encode("utf-8") if isinstance(content, str) else content
    # mkstemp creates the file 0600 regardless of the umask.
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def tighten(path: Path) -> bool:
    """Restrict an existing file to its owner. True when it had been readable or
    writable by other accounts and is now restricted."""
    try:
        exposed = bool(stat.S_IMODE(path.stat().st_mode) & 0o077)
    except OSError as exc:
        logger.debug("could not inspect file permissions", path=str(path), error=str(exc))
        return False
    return _restrict(path, _FILE_MODE) if exposed else False


def _restrict(path: Path, mode: int) -> bool:
    if os.name != "posix":
        return False  # Windows ACLs are inherited from the user profile
    try:
        path.chmod(mode)
        return True
    except OSError as exc:
        logger.warning("could not restrict permissions", path=str(path), error=str(exc))
        return False
