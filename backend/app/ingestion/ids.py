"""Time-ordered UUIDs (the UUIDv7 layout) for the rows ingestion writes in bulk.

raw_finding, normalized_finding and vulnerability_group_instance are keyed by uuid, and each
has one or two unique B-tree indexes on uuid columns (the primary key, normalized_finding's
raw_finding_id, the instance's normalized_finding_id). A random uuid4 lands on a random leaf
page of those indexes, so once they outgrow shared_buffers every row of a lakh-sized COPY
dirties a different page: measured on Postgres 16 here, 5 lakh rows into a table of 20 lakh
with two uuid indexes took 8.5 s with uuid4 and 2.2 s with time-ordered ids. A UUIDv7 starts
with the millisecond clock, so a batch appends to the right-hand edge of each index instead.

Still a version-tagged RFC 9562 uuid in the same column type: nothing reads the ids' order
except ties in an ORDER BY ... id, which now follow insertion order.
"""

from __future__ import annotations

import os
import random
import threading
import time
import uuid

_lock = threading.Lock()
_last_ms = 0
_seq = 0
# The random tail from a generator seeded by the OS, not a getrandom() call per id (a fifth
# of the time of a lakh of ids). Re-seeded in a forked worker so two workers never share a
# stream.
_rng = random.Random(os.urandom(32))


def _reseed() -> None:
    _rng.seed(os.urandom(32))


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reseed)


def uuid7() -> uuid.UUID:
    """A UUIDv7: 48-bit Unix milliseconds, a 12-bit sequence that keeps ids made within the
    same millisecond (or after the clock stepped back) increasing in this process, and 62
    random bits."""
    global _last_ms, _seq
    ms = time.time_ns() // 1_000_000
    with _lock:
        if ms > _last_ms:
            _last_ms, _seq = ms, 0
        else:
            _seq += 1
            if _seq > 0xFFF:  # 4,096 ids in one millisecond: borrow the next one
                _last_ms, _seq = _last_ms + 1, 0
            ms = _last_ms
        seq = _seq
    rand = _rng.getrandbits(62)
    value = (ms & 0xFFFF_FFFF_FFFF) << 80 | 0x7 << 76 | seq << 64 | 0b10 << 62 | rand
    return uuid.UUID(int=value)
