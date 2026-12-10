"""Bounded store for assembled result lists.

The store is keyed by an opaque hashable key the caller builds.  When the
store is full the least recently used resident is evicted, so admission and
eviction depend only on the visit order and never on randomness.  Stored
values are tuples of record ids; the query layer materialises fresh hit
dictionaries on every answer, so a caller mutating a returned list cannot
corrupt later answers.
"""

from __future__ import annotations

from collections import OrderedDict


class Cache:
    """A small key/value store with a bounded LRU resident set."""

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
        if key in self._data:
            self._data[key] = value
            self._data.move_to_end(key)
            return
        self._data[key] = value
        while len(self._data) > self.capacity:
            self._data.popitem(last=False)

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._data)}

    def keys(self):
        return list(self._data)
