"""Intake for raw 恶意样本扫描 output.

The collector hands over one text line per event, six pipe separated segments:
timestamp, 规则, severity, 样本路径, 摘要值 and 说明.  Intake is strict: a
line is only accepted when every segment matches its documented shape, so a
malformed segment can never reach the payload list.  Every rejection is
accounted under a stable reason code.

Each accepted line is charged two units on the supplied meter (one for the
split, one for the field work); a rejected line is charged one unit.
"""

from __future__ import annotations

import re

LEVELS = ("info", "low", "medium", "high", "critical")

MSG_MAX = 120
E1_MAX = 90
TS_MIN = 1600000000
TS_MAX = 1900000000

_TS = re.compile(r"[0-9]{10}\Z")
_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]{1,30}\Z")
_E1 = re.compile(r"(?:/[A-Za-z0-9._-]+)+\Z")
_E2 = re.compile(r"[0-9a-f]{16}\Z")

# Stable rejection reason codes, one per validation stage.
REASON_BAD_FIELDS = "bad_fields"
REASON_BAD_TS = "bad_ts"
REASON_BAD_RULE = "bad_rule"
REASON_BAD_SEVERITY = "bad_severity"
REASON_BAD_PATH = "bad_path"
REASON_BAD_DIGEST = "bad_digest"
REASON_BAD_HINT = "bad_hint"


def clean_message(message):
    """Collapse runs of whitespace inside a message."""
    return " ".join(message.split())


def parse_line(line):
    """Validate one raw line.

    Returns ``(record, reason)``: exactly one is ``None``.  The record carries
    the normalised fields with ids left to the builder.
    """
    parts = line.strip().split("|")
    if len(parts) != 6:
        return None, REASON_BAD_FIELDS
    ts_text, key, severity, path, digest, message = parts

    if not _TS.match(ts_text) or not (TS_MIN <= int(ts_text) <= TS_MAX):
        return None, REASON_BAD_TS

    key = key.lower()
    if not _KEY.match(key):
        return None, REASON_BAD_RULE

    severity = severity.lower()
    if severity not in LEVELS:
        return None, REASON_BAD_SEVERITY

    if not _E1.match(path) or len(path) > E1_MAX:
        return None, REASON_BAD_PATH

    if not _E2.match(digest):
        return None, REASON_BAD_DIGEST

    message = clean_message(message)
    if not message or len(message) > MSG_MAX:
        return None, REASON_BAD_HINT

    return (
        {
            "ts": int(ts_text),
            "rule": key,
            "severity": severity,
            "path": path,
            "digest": digest,
            "hint": message,
        },
        None,
    )


def parse_lines(lines, meter=None):
    """Split raw lines into records and rejection reasons."""
    from . import Meter

    meter = meter if meter is not None else Meter()
    records = []
    reasons = {}
    for line in lines:
        record, reason = parse_line(line)
        if reason is not None:
            meter.charge(1)
            reasons[reason] = reasons.get(reason, 0) + 1
            continue
        meter.charge(2)
        record["id"] = len(records)
        records.append(record)
    return records, reasons
