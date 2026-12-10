"""Key index over accepted records.

Records are stored column by column in typed arrays instead of as a list of
dictionaries, which keeps the resident footprint flat as the batch grows.
Rule and 样本路径 strings are interned once and referenced by integer ids.
Each rule's posting is kept in the canonical hit order, newest timestamp first
with the record id as the tie breaker, so a query is one short walk.

Serialisation is a fixed little endian binary layout with no wall clock
reading: the same index always renders the same bytes, and
``serialize(deserialize(data))`` reproduces ``data`` exactly.
"""

from __future__ import annotations

import sys
from array import array
from struct import unpack_from

LEVELS = ("info", "low", "medium", "high", "critical")
_RANK = {name: position for position, name in enumerate(LEVELS)}

_MAGIC = b"YA22"
_U32 = 4


def severity_rank(severity):
    """Numeric rank for a severity name; unknown names sort with the lowest."""
    return _RANK.get(severity, 0)


class Builder:
    """Collects records one at a time without materialising a second batch."""

    def __init__(self):
        self._ts = array("i")
        self._rank = array("b")
        self._rule = array("i")
        self._path = array("i")
        self._rule_map = {}
        self._path_map = {}
        self._rules = []
        self._paths = []
        self._postings = {}

    def add(self, record):
        rid = len(self._ts)
        rule = record["rule"]
        rule_id = self._rule_map.get(rule)
        if rule_id is None:
            rule_id = len(self._rules)
            self._rule_map[rule] = rule_id
            self._rules.append(rule)
        path = record["path"]
        path_id = self._path_map.get(path)
        if path_id is None:
            path_id = len(self._paths)
            self._path_map[path] = path_id
            self._paths.append(path)
        self._ts.append(int(record["ts"]))
        self._rank.append(severity_rank(record["severity"]))
        self._rule.append(rule_id)
        self._path.append(path_id)
        self._postings.setdefault(rule_id, []).append(rid)

    def finalize(self, meter=None):
        """Freeze the index.

        Filing work is already accounted at intake, so finalize performs no
        extra charges; the meter argument is accepted for callers that thread
        one through every stage.
        """
        n = len(self._ts)

        rule_order = sorted(range(len(self._rules)), key=self._rules.__getitem__)
        rule_remap = [0] * len(self._rules)
        rules = [""] * len(self._rules)
        for new_id, old_id in enumerate(rule_order):
            rule_remap[old_id] = new_id
            rules[new_id] = self._rules[old_id]

        path_order = sorted(range(len(self._paths)), key=self._paths.__getitem__)
        path_remap = [0] * len(self._paths)
        paths = [""] * len(self._paths)
        for new_id, old_id in enumerate(path_order):
            path_remap[old_id] = new_id
            paths[new_id] = self._paths[old_id]

        rule_col = array("i", (rule_remap[v] for v in self._rule))
        path_col = array("i", (path_remap[v] for v in self._path))

        ts = self._ts
        postings = {}
        for old_id, ids in self._postings.items():
            ordered = sorted(ids, key=lambda rid: (-ts[rid], rid))
            postings[rule_remap[old_id]] = array("i", ordered)

        return {
            "ts": ts,
            "rank": self._rank,
            "rule": rule_col,
            "path": path_col,
            "rules": tuple(rules),
            "paths": tuple(paths),
            "postings": postings,
        }


def build(records, meter=None):
    """Build the index from a materialised list of records."""
    builder = Builder()
    for record in records:
        builder.add(record)
    return builder.finalize(meter=meter)


def _le_bytes(values):
    """Typed array bytes in little endian order."""
    if sys.byteorder == "little" or values.typecode == "b":
        return values.tobytes()
    copy = array(values.typecode, values)
    copy.byteswap()
    return copy.tobytes()


def _u16_text(text):
    raw = text.encode("utf-8")
    return len(raw).to_bytes(2, "little") + raw


def serialize(index):
    """Render the index as deterministic little endian bytes."""
    ts = index["ts"]
    rank = index["rank"]
    rule_col = index["rule"]
    path_col = index["path"]
    rules = index["rules"]
    paths = index["paths"]
    postings = index["postings"]
    n = len(ts)

    out = bytearray()
    out += _MAGIC
    out += n.to_bytes(_U32, "little")
    out += _le_bytes(ts)
    out += _le_bytes(rank)
    out += _le_bytes(rule_col)
    out += _le_bytes(path_col)

    out += len(rules).to_bytes(_U32, "little")
    for name in rules:
        out += _u16_text(name)

    out += len(paths).to_bytes(_U32, "little")
    for name in paths:
        out += _u16_text(name)

    out += len(postings).to_bytes(_U32, "little")
    for rule_id in sorted(postings):
        ids = postings[rule_id]
        out += rule_id.to_bytes(_U32, "little")
        out += len(ids).to_bytes(_U32, "little")
        out += _le_bytes(ids)
    return bytes(out)


def _read_texts(data, cursor, count):
    names = []
    for _ in range(count):
        (length,) = unpack_from("<H", data, cursor)
        cursor += 2
        names.append(data[cursor:cursor + length].decode("utf-8"))
        cursor += length
    return tuple(names), cursor


def _read_int_array(data, cursor, count):
    if count:
        values = array("i")
        values.frombytes(data[cursor:cursor + count * values.itemsize])
        if sys.byteorder != "little":
            values.byteswap()
        cursor += count * values.itemsize
        return values, cursor
    return array("i"), cursor


def deserialize(data):
    """Rebuild an index from :func:`serialize` output."""
    if data[:4] != _MAGIC:
        raise ValueError("unknown index payload")
    cursor = 4
    (n,) = unpack_from("<I", data, cursor)
    cursor += _U32

    ts, cursor = _read_int_array(data, cursor, n)
    rank = array("b")
    if n:
        rank.frombytes(data[cursor:cursor + n])
        cursor += n
    rule_col, cursor = _read_int_array(data, cursor, n)
    path_col, cursor = _read_int_array(data, cursor, n)

    (rule_count,) = unpack_from("<I", data, cursor)
    cursor += _U32
    rules, cursor = _read_texts(data, cursor, rule_count)

    (path_count,) = unpack_from("<I", data, cursor)
    cursor += _U32
    paths, cursor = _read_texts(data, cursor, path_count)

    (post_count,) = unpack_from("<I", data, cursor)
    cursor += _U32
    postings = {}
    for _ in range(post_count):
        rule_id, count = unpack_from("<II", data, cursor)
        cursor += 2 * _U32
        ids, cursor = _read_int_array(data, cursor, count)
        postings[rule_id] = ids

    return {
        "ts": ts,
        "rank": rank,
        "rule": rule_col,
        "path": path_col,
        "rules": rules,
        "paths": paths,
        "postings": postings,
    }
