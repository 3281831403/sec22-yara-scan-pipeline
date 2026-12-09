"""Condition validation and hit assembly.

A condition is ``{"rule", "min_severity", "limit"}`` and nothing else.  It is
validated before any state is touched: a malformed condition is simply
answered ``ok: False`` and leaves the cache, the counters and the index exactly
as they were.

Assembly walks the rule's posting list, which the index keeps ordered newest
first (ties by acceptance id).  Matching records are emitted in that order and
the walk stops once ``limit`` hits have been collected, so the severity floor
is applied before trimming and the answer is identical to filtering the whole
rule bucket and sorting it.  Severity is compared by numeric rank, never by
the name.
"""

from __future__ import annotations

import re

from . import Meter
from .index import severity_rank

LEVELS = ("info", "low", "medium", "high", "critical")
LIMIT_MAX = 50

_RULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{1,30}\Z")
_FIELDS = frozenset(("rule", "min_severity", "limit"))


def validate(spec):
    """Return ``(ok, reason)`` for a condition."""
    if not isinstance(spec, dict):
        return False, "bad_spec"
    if set(spec) != _FIELDS:
        return False, "bad_spec"
    rule = spec.get("rule")
    if not isinstance(rule, str) or not _RULE.match(rule):
        return False, "bad_rule"
    severity = spec.get("min_severity")
    if not isinstance(severity, str) or severity not in LEVELS:
        return False, "bad_severity"
    limit = spec.get("limit")
    if isinstance(limit, bool) or not isinstance(limit, int):
        return False, "bad_limit"
    if limit < 1 or limit > LIMIT_MAX:
        return False, "bad_limit"
    return True, ""


def _pack(record):
    return (
        record["id"],
        record["ts"],
        record["rule"],
        record["severity"],
        record["path"],
    )


def _unpack(entry):
    return {
        "id": entry[0],
        "ts": entry[1],
        "rule": entry[2],
        "severity": entry[3],
        "path": entry[4],
    }


def run(index, cache, spec, meter=None):
    """Assemble the hits for an already validated condition."""
    meter = meter if meter is not None else Meter()
    rule = spec["rule"]
    limit = spec["limit"]
    floor = severity_rank(spec["min_severity"])
    cache_key = (rule, spec["min_severity"], limit)

    stored = cache.get(cache_key)
    if stored is not None:
        return [_unpack(entry) for entry in stored]

    records = index["records"]
    out = []
    for record_id in index["postings"].get(rule, ()):
        meter.charge(1)
        record = records[record_id]
        if severity_rank(record["severity"]) < floor:
            continue
        meter.charge(1)
        out.append(_pack(record))
        if len(out) == limit:
            break
    cache.put(cache_key, tuple(out))
    return [_unpack(entry) for entry in out]
