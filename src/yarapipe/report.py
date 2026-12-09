"""Run summary.

The summary is a fixed eleven item view of a run: the intake counters, the
query counters, the cache counters and the busiest 样本路径.  It carries no
wall clock reading, so building the same batch twice renders byte identical
text.  Keys are sorted when rendered because the summary is pasted into
incident tickets.
"""

from __future__ import annotations

import json


def _top_paths(records, limit=3):
    counts = {}
    for record in records:
        path = record["path"]
        counts[path] = counts.get(path, 0) + 1
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [path for path, _count in ordered[:limit]]


def build(state):
    """Collect the counters for a run."""
    stats = state["stats"]
    cache = state["cache"].stats()
    index = state["index"]
    return {
        "accepted": int(stats.get("accepted", 0)),
        "rejected": int(stats.get("rejected", 0)),
        "reject_reasons": dict(stats.get("reject_reasons", {})),
        "records": int(stats.get("accepted", 0)),
        "rules": len(index.get("vocab", ())),
        "requests": int(stats.get("requests", 0)),
        "hits": int(stats.get("hits", 0)),
        "cache_hits": int(cache["hits"]),
        "cache_misses": int(cache["misses"]),
        "top_paths": _top_paths(index.get("records", ())),
        "version": "1",
    }


def render(report):
    """Render a summary as text."""
    return json.dumps(report, indent=1, sort_keys=True)
