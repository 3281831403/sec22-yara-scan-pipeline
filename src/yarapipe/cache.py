"""Bounded store for assembled result lists.

The store is keyed by an opaque key the caller builds.  When the store is full
the least recently used resident is dropped; that keeps a burst of distinct
conditions bounded while a repeated visit to a condition stays resident.  A
capacity of zero means nothing is stored at all.

Values are immutable tuples.  :mod:`yarapipe.query` rebuilds fresh hit
dictionaries from them on every call, so a caller that edits a returned list
cannot reach the stored copy.
"""

from __future__ import annotations

from collections import OrderedDict


class Cache:
    """A small key/value store with bounded resident count."""

    def __init__(self, capacity=8):
        self.capacity = max(0, int(capacity))
        self._data = OrderedDict()
        self.hits = 0
        self.misses = 0

    def get(self, key):
        if key in self._data:
            self.hits += 1
            self._data.move_to_end(key)
            return self._data[key]
        self.misses += 1
        return None

    def put(self, key, value):
        if self.capacity <= 0:
            return
        if key in self._data:
            self._data.move_to_end(key)
            self._data[key] = value
            return
        if len(self._data) >= self.capacity:
            self._data.popitem(last=False)
        self._data[key] = value

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._data)}

    def keys(self):
        return sorted(self._data, key=repr)
