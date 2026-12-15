"""Keep the inventory source and its mapping in the same database transaction."""
import hashlib
import os
import tempfile
from pathlib import Path

from sqlalchemy import delete, insert, select
from sqlalchemy.orm import object_session

from app.config import settings
from app.models.inventory_import import InventoryImport, InventoryFileChunk

INLINE = 16 * 1024 * 1024
BLOCK = 4 * 1024 * 1024
MARKER = b"\x00inventory-chunks-v1:"


def persist(db, inv: InventoryImport, path: Path):
    """Store every byte or fail the import. The caller owns commit/rollback."""
    size = path.stat().st_size
    if not size:
        raise ValueError("Inventory file is empty.")
    if size > settings.max_upload_mb * 1024 * 1024:
        raise ValueError(f"Inventory exceeds the {settings.max_upload_mb} MB upload limit.")
    replace_chunks = inv not in db.new and (inv.content or b"").startswith(MARKER)
    db.flush()
    if replace_chunks:
        db.execute(delete(InventoryFileChunk).where(InventoryFileChunk.inventory_id == inv.id))
    with path.open("rb") as stream:
        if size <= INLINE:
            data = stream.read()
            if len(data) != size:
                raise OSError("Incomplete inventory read")
            inv.content = data
            return
        digest = hashlib.sha256()
        position = 0
        while chunk := stream.read(BLOCK):
            digest.update(chunk)
            db.execute(insert(InventoryFileChunk).values(inventory_id=inv.id, position=position, data=chunk))
            position += 1
        if stream.tell() != size:
            raise OSError("Incomplete inventory read")
        inv.content = MARKER + f"{size}:{digest.hexdigest()}".encode()


def _write_copy(inv, data, stream):
    if not data.startswith(MARKER):
        stream.write(data)
        return
    size, checksum = data[len(MARKER):].decode().split(":")
    digest = hashlib.sha256()
    query = (select(InventoryFileChunk.data)
             .where(InventoryFileChunk.inventory_id == inv.id)
             .order_by(InventoryFileChunk.position).execution_options(yield_per=1))
    for block in object_session(inv).scalars(query):
        digest.update(block)
        stream.write(block)
    if stream.tell() != int(size) or digest.hexdigest() != checksum:
        raise ValueError("Inventory backup is incomplete. Restore the original file on this import.")


def source(inv: InventoryImport) -> Path | None:
    """Resolve legacy storage paths and atomically restore missing or empty files."""
    original = Path(inv.storage_path)
    filename = inv.storage_path.replace(chr(92), "/").split("/")[-1]
    if not filename.startswith(f"inventory_{inv.id}."):
        filename = f"inventory_{inv.id}.{inv.file_format}"
    current = Path(settings.upload_dir) / filename
    for path in (original, current):
        if path.is_file() and path.stat().st_size:
            return path
    data = inv.content
    if not data:
        return None
    try:
        current.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=current.parent, delete=False) as out:
            temp = Path(out.name)
            try:
                _write_copy(inv, data, out)
                out.close()
                os.replace(temp, current)
            finally:
                out.close()
                temp.unlink(missing_ok=True)
        return current
    except OSError:
        # Smaller files can be parsed from memory even with no writable upload volume.
        if data.startswith(MARKER):
            raise OSError("The inventory backup exists, but the upload directory is not writable. "
                          "Free disk space or restore write access and retry.")
        return None


def source_args(inv: InventoryImport) -> dict:
    path = source(inv)
    if path is not None:
        return {"path": str(path)}
    if inv.content:
        return {"content": inv.content}
    return {}
