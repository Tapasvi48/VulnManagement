"""Staged uploads: a file is sent once, kept on disk under an upload id, previewed from there
and imported by that id (POST /api/imports/uploads -> /api/imports/preview -> the scan or
inventory import with upload_id).

The browser used to send the whole file twice (once to preview it, once to import it) and the
inventory upload parsed every row of the workbook inside the request. Now the bytes are
streamed to disk in large chunks as they arrive, the preview reads only the first rows of the
stored file, and the import moves the stored file into place (a rename, no copy).

Staged files nobody imports are removed after STAGED_TTL_HOURS (checked at startup and on
every new upload).
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
import uuid
from pathlib import Path

from app.config import settings

logger = logging.getLogger(__name__)

STAGED_TTL_HOURS = 24
_ID = re.compile(r"^[0-9a-f]{32}$")


def staged_dir() -> Path:
    path = Path(settings.upload_dir) / "staged"
    path.mkdir(parents=True, exist_ok=True)
    return path


def suffix_of(filename: str | None) -> str:
    return Path(filename or "").suffix.lower()[:16]


def new_upload(filename: str | None) -> tuple[str, Path]:
    upload_id = uuid.uuid4().hex
    return upload_id, staged_dir() / f"{upload_id}{suffix_of(filename)}"


def save_meta(upload_id: str, meta: dict) -> None:
    dest = staged_dir() / f"{upload_id}.json"
    tmp = dest.with_suffix(f".{uuid.uuid4().hex}.tmp")
    try:
        tmp.write_text(json.dumps(meta))
        tmp.replace(dest)
    finally:
        tmp.unlink(missing_ok=True)


def get(upload_id: str) -> tuple[Path, dict] | None:
    """(stored file, metadata) of a staged upload, or None (unknown, expired or imported)."""
    if not upload_id or not _ID.match(upload_id):
        return None
    meta_path = staged_dir() / f"{upload_id}.json"
    try:
        meta = json.loads(meta_path.read_text())
    except (OSError, ValueError):
        return None
    path = staged_dir() / f"{upload_id}{suffix_of(meta.get('filename'))}"
    if not path.exists():
        return None
    return path, meta


def take(upload_id: str, dest: Path) -> dict | None:
    """Moves a staged upload to `dest` (the import's own file) and forgets it. Its metadata,
    or None when there is no such upload."""
    found = get(upload_id)
    if found is None:
        return None
    path, meta = found
    dest.parent.mkdir(parents=True, exist_ok=True)
    os.replace(path, dest)
    (staged_dir() / f"{upload_id}.json").unlink(missing_ok=True)
    return meta


def discard(upload_id: str) -> bool:
    found = get(upload_id)
    if found is None:
        return False
    found[0].unlink(missing_ok=True)
    (staged_dir() / f"{upload_id}.json").unlink(missing_ok=True)
    return True


def cleanup(max_age_hours: float = STAGED_TTL_HOURS) -> int:
    """Removes staged files (and partial ones a dropped connection left) older than the TTL."""
    removed = 0
    try:
        cutoff = time.time() - max_age_hours * 3600
        for entry in staged_dir().iterdir():
            try:
                if entry.is_file() and entry.stat().st_mtime < cutoff:
                    entry.unlink()
                    removed += 1
            except OSError:
                continue
    except OSError:
        logger.debug("staged upload cleanup failed", exc_info=True)
    return removed
