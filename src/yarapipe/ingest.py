"""Strict intake for raw 恶意样本扫描 output.

The collector hands over one text line per event, six pipe separated segments:
timestamp, 规则, severity, 样本路径, 摘要值 and 说明.  A line is kept only when
every documented segment is well formed; anything else is dropped and charged
to one rejection reason.  The accepted record keeps its fields normalised: the
规则 and severity names are lower cased, the 说明 is whitespace collapsed, and
the id is the acceptance order (the batch's reference numbering).

Work is minimal on purpose: one unit per line touched.  Filing the accepted
records into the index is accounted separately by :mod:`yarapipe.index`.
"""

from __future__ import annotations

import re

from . import Meter

LEVELS = ("info", "low", "medium", "high", "critical")

_TS = re.compile(r"[0-9]{10}\Z")
_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]{1,30}\Z")
_PATH = re.compile(r"(?:/[A-Za-z0-9._-]+)+\Z")
_DIGEST = re.compile(r"[0-9a-f]{16}\Z")

TS_MIN = 1600000000
TS_MAX = 1900000000
PATH_MAX = 90
MSG_MAX = 120


def clean_message(message):
    """Collapse runs of whitespace inside a message."""
    return " ".join(message.split())


def _reject(reasons, code):
    reasons[code] = reasons.get(code, 0) + 1


def _intern(pool, value):
    """Return a shared copy of a repeated field value."""
    return pool.setdefault(value, value)


def parse_lines(lines, meter=None):
    """Split raw lines into records.

    Returns ``(records, reasons)``.  ``reasons`` maps a short code to the number
    of lines dropped for it; ids are assigned in acceptance order starting at 0.
    """
    meter = meter if meter is not None else Meter()
    records = []
    reasons = {}
    rules = {}
    severities = {}
    paths = {}
    hints = {}
    for line in lines:
        meter.charge(1)
        parts = str(line).strip().split("|")
        if len(parts) != 6:
            _reject(reasons, "bad_fields")
            continue
        ts_text, key_text, severity_text, path, digest, message = parts

        if not _TS.match(ts_text):
            _reject(reasons, "bad_timestamp")
            continue
        stamp = int(ts_text)
        if not TS_MIN <= stamp <= TS_MAX:
            _reject(reasons, "bad_timestamp")
            continue

        key = key_text.lower()
        if not _KEY.match(key):
            _reject(reasons, "bad_rule")
            continue

        severity = severity_text.lower()
        if severity not in LEVELS:
            _reject(reasons, "bad_severity")
            continue

        if not _PATH.match(path) or len(path) > PATH_MAX:
            _reject(reasons, "bad_path")
            continue

        if not _DIGEST.match(digest):
            _reject(reasons, "bad_digest")
            continue

        message = clean_message(message)
        if not message or len(message) > MSG_MAX:
            _reject(reasons, "bad_hint")
            continue

        records.append(
            {
                "id": len(records),
                "ts": stamp,
                "rule": _intern(rules, key),
                "severity": _intern(severities, severity),
                "path": _intern(paths, path),
                "digest": digest,
                "hint": _intern(hints, message),
            }
        )
    return records, reasons
