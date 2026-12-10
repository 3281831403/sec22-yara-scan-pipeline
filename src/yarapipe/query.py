"""Condition validation and hit assembly.

A condition is ``{"rule", "min_severity", "limit"}``.  Validation is strict:
an unknown 规则 or severity, a non integer or out of range limit, a missing
field or a non dictionary condition is rejected, and a rejected condition
never touches the cache or the counters.

Assembly walks the rule posting, which is already stored newest first with the
record id as the tie breaker.  The severity floor narrows the candidates first
and only the requested limit is materialised, so a floor can never widen the
work.  Cache residents are id tuples; every answer gets freshly built hit
dictionaries, keeping stored state safe from caller mutation.
"""

from __future__ import annotations

from . import Meter
from .ingest import LEVELS, _KEY

LIMIT_MAX = 50
_RANK = {name: position for position, name in enumerate(LEVELS)}


def validate(spec):
    """Return ``(ok, reason)`` for a condition."""
    if not isinstance(spec, dict):
        return False, "bad_spec"
    if set(spec) != {"rule", "min_severity", "limit"}:
        return False, "bad_spec"
    key = spec.get("rule")
    if not isinstance(key, str) or not _KEY.match(key):
        return False, "bad_rule"
    severity = spec.get("min_severity")
    if not isinstance(severity, str) or severity not in _RANK:
        return False, "bad_severity"
    limit = spec.get("limit")
    if isinstance(limit, bool) or not isinstance(limit, int):
        return False, "bad_limit"
    if limit < 1 or limit > LIMIT_MAX:
        return False, "bad_limit"
    return True, ""


def _hit(index, rid):
    return {
        "id": rid,
        "ts": index["ts"][rid],
        "rule": index["rules"][index["rule"][rid]],
        "severity": LEVELS[index["rank"][rid]],
        "path": index["paths"][index["path"][rid]],
    }


def run(index, cache, spec, meter=None):
    """Assemble the hits for an already validated condition."""
    meter = meter if meter is not None else Meter()
    key = spec["rule"]
    floor = _RANK[spec["min_severity"]]
    limit = spec["limit"]
    cache_key = (key, spec["min_severity"], limit)

    resident = cache.get(cache_key)
    if resident is None:
        rule_ids = index["rules"]
        rule_id = None
        for candidate, name in enumerate(rule_ids):
            if name == key:
                rule_id = candidate
                break
        ids = []
        if rule_id is not None:
            postings = index["postings"]
            ts = index["ts"]
            rank = index["rank"]
            for rid in postings.get(rule_id, ()):
                meter.charge(1)
                if rank[rid] < floor:
                    continue
                ids.append(rid)
                if len(ids) >= limit:
                    break
        resident = tuple(ids)
        cache.put(cache_key, resident)

    return [_hit(index, rid) for rid in resident]
