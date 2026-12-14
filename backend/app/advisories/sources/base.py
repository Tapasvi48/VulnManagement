"""What every advisory adapter gets and returns."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from app.advisories.store import AdvisoryRecord


@dataclass
class SourceContext:
    db: Session
    config: dict
    # Incremental state of the last good run (feed status details): watermarks and
    # conditional-GET validators. The adapter returns the new state in SourceRun.state.
    state: dict
    # Writes a batch of records (upsert, flush) - adapters call it as they go.
    emit: Callable[[list[AdvisoryRecord]], None]
    # The scanned / inventory software, "vendor:product" -> [(group id, version)].
    estate: dict = field(default_factory=dict)


@dataclass
class SourceRun:
    state: dict = field(default_factory=dict)
    documents: int = 0  # documents / records read
    requests: int = 0
    not_modified: int = 0
    errors: list[str] = field(default_factory=list)
    watermark: str | None = None
    details: dict = field(default_factory=dict)

    def error(self, where: str, exc: BaseException | str) -> None:
        from app.prioritization.feed_status import describe_error

        text = exc if isinstance(exc, str) else describe_error(exc)
        self.errors.append(f"{where}: {text}"[:300])
