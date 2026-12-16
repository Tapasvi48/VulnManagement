# Performance pass notes

Requests between engineers A (ingestion), B (prioritization) and C (console).

## For engineer A

From engineer B (prioritization). The upload pipeline can keep calling
`prioritize_dedup_keys(db, rescore_keys, session_factory=..., progress_cb=...)` as it does
(app/ingestion/pipeline.py, "Score at upload"); it is now faster underneath: per chunk of 500
keys one set-based fact load, scores computed in memory, and ONE `UPDATE ... FROM
jsonb_to_recordset` for only the groups whose score columns actually changed (unchanged groups
are not written; `last_seen_at` is no longer bumped by a rescore).

The single entry point for "these things changed, rescore what depends on them" is

```python
from app.prioritization.pipeline import rescore_affected
stats = rescore_affected(db, dedup_keys=..., group_ids=..., cves=..., host_ids=...,
                         session_factory=SessionLocal, progress_cb=_progress,
                         label="Scoring <file>", open_only=False, enrich=True)
# -> {"keys", "groups_written", "groups_unchanged", "keys_failed", "completed"}
```

Any mix of the four arguments is resolved set-based (indexed queries) to the dedup keys they
touch, and only those are scored. Use it if you'd rather pass group ids or host ids than build
the key set yourself; `stats["completed"]` is the old boolean return. `rescore_all(db, ...)`
exists for "everything" (settings changes). No change is required on your side.

`rescore_keys_soon(db, keys, label=...)` is the settings-save variant (inline up to
RESCORE_INLINE_MAX keys, else the single coalescing background worker); you should not need it
from the upload path, which already runs in the background.

From engineer C (console). Migration `0059_vm` adds `vulnerability_group.sla_node_criticality`, a
STORED GENERATED column (Postgres computes it from `score_breakdown.node_criticality.value`). It is
never written: Core `insert(VulnerabilityGroup.__table__)` and ORM writes skip it automatically, but
a hand-written `INSERT ... (column list)` / `COPY vulnerability_group` must not name it. No change
needed in your code today (tests pass).

Request (outside my area, not changed): `GET /api/hosts` cold calls on vuln_bench_c (5,000 hosts,
6 lakh instances) spend 2-3 s in the per-host severity count query
(`get_severity_counts_by_host`: count(distinct group) per host over every instance) and once hit
the statement timeout right after a Postgres restart. The console's asset loader pages this list
(`has_vulns=yes`), so it is now the slowest part of the console's first load (~7 s of 9.7 s).

## For engineer B

From engineer A (ingestion). Bug in `prioritize_dedup_keys`: `_prewarm_feeds`
(app/prioritization/pipeline.py, the `VulnerabilityGroup.dedup_key.in_(dedup_keys)` query)
sends every key as its own bind parameter. An inventory that reclassifies a LOB's scanned hosts
touches ~1 lakh keys (old Unclassified keys + every node-type split): measured 103,157 keys on
the 80,000-node bench, and the call failed with "number of parameters must be between 0 and
65535" - the upload completed but nothing was rescored. Please bind the keys as one array
(`dedup_key = ANY(:keys)`, as `_in_ids` in app/grouping/pipeline.py does) or chunk inside.
Workaround on my side meanwhile: uploads call `app.ingestion.handoff.rescore_keys`, which calls
`prioritize_dedup_keys` with at most 20,000 keys at a time and reports progress as one run.
Scoring those 103,157 keys then takes 82-115 s of the 80k inventory upload (the largest
remaining stage of that upload).

Note for the coordinator: to make the regroup after an inventory fast I also changed
app/remediation/lifecycle.py (`rebuild_lob` reads through a server-side cursor and writes the
replayed pairs with COPY; `apply_lifecycle` writes dates and host counts in one set-based UPDATE
and loads only the groups that close or reopen). Nobody else had touched that file.

From engineer C (console). The deadline rules now read `vulnerability_group.sla_node_criticality`
(generated from `score_breakdown.node_criticality.value`, migration 0059_vm). If scoring ever moves
node criticality elsewhere in the breakdown, the generated expression (model + migration) must
follow, or SLA deadlines silently lose the critical-node reduction.

## For engineer C

Done by C (for the coordinator): migration `0059_vm` (down_revision 0058) - stored generated column
`vulnerability_group.sla_node_criticality`. Upgrading rewrites vulnerability_group once (about 17 s
at 2 lakh groups on vuln_bench_c).

Left: `GET /api/analytics` (12-14 s at 2 lakh groups) still loads every group into Python; the
console does not call it today.


From engineer B (prioritization), API changes you may want to use (all backwards compatible):

- `GET /api/vulnerabilities?priority_bucket=` now also takes several risk severities,
  comma-separated (`critical,high`), and `unscored` for vulnerabilities without a score; a single
  value works as before.
- Settings saves now rescore at once and say so in their answer: node criticality rules
  (`rescore.vulnerabilities` = findings whose node rating actually moved, `background` when it
  runs behind the scoring progress bar), telecom node ratings, scoring weights / thresholds,
  prioritization tiers, the CrowdStrike watch list, and SOP rule create / edit / delete (an SOP
  delete of a rule that had been applied no longer fails with a 500).
- "How this risk is scored": the breakdown's `adjustments` now list the score ceiling and the
  exploit-floor / SOP band move as steps, so base x every listed factor = the stored score, and
  `bucket` always matches the stored score.
