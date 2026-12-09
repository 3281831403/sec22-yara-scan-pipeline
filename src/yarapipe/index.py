"""Key index over accepted records.

The index keeps one record list plus, per 规则, the ids of its records ordered
newest first (ties broken by acceptance id, exactly the order a hit list must
use).  A lookup therefore walks the matching rule's posting list and can stop
as soon as the requested number of hits has been assembled.

The on-disk form is a compact deterministic binary layout: a sorted rule
vocabulary, a sorted path vocabulary, the timestamp sequence as zig-zag
deltas, and one small tuple of vocabulary indices per record.  It carries no
clock reading, so building the same batch twice produces identical bytes; the
serialised form round-trips byte for byte.
"""

from __future__ import annotations

from . import Meter

LEVELS = ("info", "low", "medium", "high", "critical")

_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

_MAGIC = b"YA22"
_FORMAT = 1


def severity_rank(severity):
    """Numeric rank for a severity name; unknown names sort with the lowest."""
    return _RANK.get(severity, 0)


def _structure(records, postings):
    ordered = {}
    for key, ids in postings.items():
        ordered[key] = sorted(ids, key=lambda rid: (-records[rid]["ts"], rid))
    return {
        "records": list(records),
        "postings": ordered,
        "vocab": sorted(ordered),
    }


def build(records, meter=None):
    """Build the index; one unit is charged per record filed."""
    meter = meter if meter is not None else Meter()
    postings = {}
    for record in records:
        meter.charge(1)
        postings.setdefault(record["rule"], []).append(record["id"])
    return _structure(records, postings)


def _write_varint(buffer, value):
    while value >= 0x80:
        buffer.append((value & 0x7F) | 0x80)
        value >>= 7
    buffer.append(value & 0x7F)


def _read_varint(data, position):
    shift = 0
    value = 0
    while True:
        byte = data[position]
        position += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, position
        shift += 7


def _zigzag(value):
    return value * 2 if value >= 0 else -value * 2 - 1


def _unzigzag(value):
    return value // 2 if value % 2 == 0 else -(value // 2) - 1


def _write_text(buffer, text):
    encoded = text.encode("utf-8")
    _write_varint(buffer, len(encoded))
    buffer.extend(encoded)


def _read_text(data, position):
    length, position = _read_varint(data, position)
    return data[position:position + length].decode("utf-8"), position + length


def serialize(index):
    """Write the index out as bytes."""
    records = index["records"]
    rules = sorted({record["rule"] for record in records})
    paths = sorted({record["path"] for record in records})
    rule_ids = {rule: position for position, rule in enumerate(rules)}
    path_ids = {path: position for position, path in enumerate(paths)}

    out = bytearray(_MAGIC)
    out.append(_FORMAT)
    _write_varint(out, len(rules))
    for rule in rules:
        _write_text(out, rule)
    _write_varint(out, len(paths))
    for path in paths:
        _write_text(out, path)
    _write_varint(out, len(records))
    previous = 0
    for record in records:
        stamp = record["ts"]
        _write_varint(out, _zigzag(stamp - previous))
        previous = stamp
        _write_varint(out, rule_ids[record["rule"]])
        out.append(LEVELS.index(record["severity"]))
        _write_varint(out, path_ids[record["path"]])
    return bytes(out)


def deserialize(data):
    """Rebuild an index from :func:`serialize` output."""
    data = bytes(data)
    if not data.startswith(_MAGIC) or len(data) < len(_MAGIC) + 1:
        raise ValueError("unknown index payload")
    position = len(_MAGIC)
    if data[position] != _FORMAT:
        raise ValueError("unknown index format")
    position += 1

    count, position = _read_varint(data, position)
    rules = []
    for _ in range(count):
        rule, position = _read_text(data, position)
        rules.append(rule)
    count, position = _read_varint(data, position)
    paths = []
    for _ in range(count):
        path, position = _read_text(data, position)
        paths.append(path)

    count, position = _read_varint(data, position)
    records = []
    previous = 0
    for record_id in range(count):
        delta, position = _read_varint(data, position)
        previous += _unzigzag(delta)
        rule_id, position = _read_varint(data, position)
        severity_id = data[position]
        position += 1
        path_id, position = _read_varint(data, position)
        records.append(
            {
                "id": record_id,
                "ts": previous,
                "rule": rules[rule_id],
                "severity": LEVELS[severity_id],
                "path": paths[path_id],
                "digest": "",
                "hint": "",
            }
        )
    if position != len(data):
        raise ValueError("trailing bytes in index payload")
    postings = {}
    for record in records:
        postings.setdefault(record["rule"], []).append(record["id"])
    return _structure(records, postings)
