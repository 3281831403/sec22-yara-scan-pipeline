"""Run summary.

The summary stays small and flat: eleven fixed fields, the rejection reason
breakdown and the busiest 样本路径 (at most three).  Nothing here reads a wall
clock or a source order, so two identical batches render byte for byte
identical summaries.
"""

from __future__ import annotations

import json


def build(state):
    """Collect the counters for a run."""
    stats = state["stats"]
    accepted = int(stats.get("accepted", 0))
    rejected = int(stats.get("rejected", 0))
    reasons = dict(stats.get("reject_reasons", {}))

    index = state.get("index")
    rules = 0
    top_paths = []
    if index is not None:
        rules = len(index["rules"])
        counts = [0] * len(index["paths"])
        for path_id in index["path"]:
            counts[path_id] += 1
        ordered = sorted(
            ((count, index["paths"][pid]) for pid, count in enumerate(counts)),
            key=lambda item: (-item[0], item[1]),
        )
        top_paths = [[name, count] for name, count in ordered[:3]]

    cache_stats = state["cache"].stats()
    return {
        "accepted": accepted,
        "rejected": rejected,
        "reject_reasons": reasons,
        "records": accepted,
        "rules": rules,
        "requests": int(stats.get("requests", 0)),
        "hits": int(stats.get("hits", 0)),
        "cache_hits": cache_stats["hits"],
        "cache_misses": cache_stats["misses"],
        "top_paths": top_paths,
        "version": "1",
    }


def render(report):
    """Render a summary as deterministic JSON text."""
    return json.dumps(report, indent=1, sort_keys=True, ensure_ascii=False)
