"""Extra contract checks mirroring the task statement, not part of pytest."""

from __future__ import annotations

import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from yarapipe import index, pipeline  # noqa: E402

LEVELS = ("info", "low", "medium", "high", "critical")
KEYS = ('apt_loader', 'crypt_miner', 'ransom_lock', 'webshell_x', 'persist_run',
        'keylog_win', 'dropper_bin', 'rat_beacon', 'spy_agent', 'trojan_dl',
        'worm_prop', 'miner_x')
E1S = ('/srv/app/a.bin', '/srv/app/b.bin', '/opt/run/c.dll', '/opt/run/d.dll',
       '/tmp/x/e.tmp', '/tmp/x/f.tmp', '/data/q/g.dat', '/data/q/h.dat')
MSGS = ('加载', '注入', '释放', '加密', '回连', '复制', '隐藏', '启动')
WEIGHTS = (0.35, 0.3, 0.15, 0.12, 0.08)
RANK = {name: i for i, name in enumerate(LEVELS)}


def row(ts, key, level, e1, e2, msg):
    return "%s|%s|%s|%s|%s|%s" % (ts, key, level, e1, e2, msg)


def make_lines(seed, n):
    rng = random.Random(seed)
    stamp = 1700000000
    out = []
    for _ in range(n):
        stamp += rng.randint(17, 57)
        level = rng.choices(LEVELS, weights=WEIGHTS)[0]
        if rng.random() < 0.15:
            level = level.upper()
        key = rng.choice(KEYS)
        if rng.random() < 0.15:
            key = key.upper()
        out.append(row(stamp, key, level, rng.choice(E1S),
                       ''.join(rng.choice('0123456789abcdef') for _ in range(16)),
                       "%s %s" % (rng.choice(MSGS), rng.choice(MSGS))))
    return out


def bad_lines():
    good = row(1700000000, KEYS[0], LEVELS[0], E1S[0], "0123456789abcdef", "clean text")
    return [
        "not-a-log-line",
        good.rsplit("|", 1)[0],
        good + "|extra",
        row(170000000, KEYS[0], LEVELS[0], E1S[0], "0123456789abcdef", "clean text"),
        row(1500000000, KEYS[0], LEVELS[0], E1S[0], "0123456789abcdef", "clean text"),
        row(1700000000, KEYS[0], "fatal", E1S[0], "0123456789abcdef", "clean text"),
        row(1700000000, "9bad", LEVELS[0], E1S[0], "0123456789abcdef", "clean text"),
        row(1700000000, KEYS[0], LEVELS[0], "srv/app", "0123456789abcdef", "clean text"),
        row(1700000000, KEYS[0], LEVELS[0], E1S[0], "0123456789abcdef", ""),
        row(1700000000, KEYS[0], LEVELS[0], E1S[0], "0123456789abcdef", "x" * 121),
    ]


def reference(lines, spec):
    import re
    _key = re.compile(r"[A-Za-z_][A-Za-z0-9_]{1,30}\Z")
    _e1 = re.compile(r"(?:/[A-Za-z0-9._-]+)+\Z")
    _e2 = re.compile(r"[0-9a-f]{16}\Z")
    _ts = re.compile(r"[0-9]{10}\Z")
    recs = []
    for line in lines:
        parts = line.strip().split("|")
        if len(parts) != 6:
            continue
        ts, key, sev, path, digest, msg = parts
        if not _ts.match(ts) or not (1600000000 <= int(ts) <= 1900000000):
            continue
        key, sev = key.lower(), sev.lower()
        if not _key.match(key):
            continue
        if sev not in RANK:
            continue
        if not _e1.match(path) or len(path) > 90 or not _e2.match(digest):
            continue
        msg = " ".join(msg.split())
        if not msg or len(msg) > 120:
            continue
        recs.append({"id": len(recs), "ts": int(ts), "rule": key,
                     "severity": sev, "path": path})
    floor = RANK[spec["min_severity"]]
    hits = [r for r in recs if r["rule"] == spec["rule"] and RANK[r["severity"]] >= floor]
    hits.sort(key=lambda h: (-h["ts"], h["id"]))
    return hits[:spec["limit"]]


def main():
    failures = []

    def check(name, cond):
        print(("PASS " if cond else "FAIL ") + name)
        if not cond:
            failures.append(name)

    lines = make_lines(99, 400)
    noisy = bad_lines() * 2 + bad_lines()[:4]  # 24 malformed
    batch = lines[:200] + noisy + lines[200:]
    specs = [{"rule": random.Random(i).choice(KEYS),
              "min_severity": random.Random(i + 1).choice(LEVELS),
              "limit": (i % 10) + 1} for i in range(20)]

    # 24 malformed all rejected, reason totals add up
    state = pipeline.build(batch, capacity=8)
    rep = pipeline.summarize(state)
    check("24 rejected", rep["rejected"] == 24)
    check("400 accepted", rep["accepted"] == 400)
    check("reason totals == 24", sum(rep["reject_reasons"].values()) == 24)
    check("summary has 11 fixed fields", len(rep) == 11)

    # correctness + exact order against independent reference
    order_ok = True
    for spec in specs:
        got = [h["id"] for h in pipeline.search(state, spec)["hits"]]
        want = [h["id"] for h in reference(batch, spec)]
        if got != want:
            order_ok = False
    check("20 conditions match reference in exact order", order_ok)

    # capacities 0/1/3/8: same answers, order-independent
    cap_ok = True
    for cap in (0, 1, 3, 8):
        s = pipeline.build(batch, capacity=cap)
        shuffled = list(reversed(range(len(specs))))
        got = {}
        for i in shuffled:
            got[i] = pipeline.search(s, specs[i])["hits"]
        for i, sp in enumerate(specs):
            if got[i] != reference(batch, sp):
                cap_ok = False
    check("capacities 0/1/3/8 stable and order-independent", cap_ok)

    # caller mutates returned list: later answers unchanged
    s = pipeline.build(batch, capacity=3)
    sp = specs[0]
    first = pipeline.search(s, sp)["hits"]
    snapshot = [dict(h) for h in first]
    first.clear()
    first.append({"id": -1, "ts": 0, "rule": "z", "severity": "info", "path": "/x"})
    second = pipeline.search(s, sp)["hits"]
    check("caller mutation does not corrupt later answers", second == snapshot)

    # bad requests leave every observable byte/counter untouched
    probe_lines = make_lines(22, 60)
    probe = pipeline.build(probe_lines, capacity=8)
    snap = (pipeline.text(probe), index.serialize(probe["index"]),
            probe["stats"].copy(), probe["cache"].stats().copy(), probe["meter"].ops)
    bad_specs = [
        {"rule": "9bad", "min_severity": LEVELS[0], "limit": 5},
        {"rule": KEYS[0], "min_severity": "fatal", "limit": 5},
        {"rule": KEYS[0], "min_severity": LEVELS[0], "limit": 0},
        {"rule": KEYS[0], "min_severity": LEVELS[0], "limit": 99},
        {"rule": "", "min_severity": LEVELS[0], "limit": 5},
        {"rule": 7, "min_severity": LEVELS[0], "limit": 5},
        {"rule": KEYS[0], "min_severity": LEVELS[0]},
        {"rule": KEYS[0], "min_severity": LEVELS[0], "limit": 5, "extra": 1},
        {"rule": KEYS[0], "min_severity": LEVELS[0], "limit": True},
        "not a condition",
    ]
    all_rejected = True
    for bsp in bad_specs:
        ans = pipeline.search(probe, bsp)
        if ans.get("ok") or ans.get("hits"):
            all_rejected = False
    check("all malformed conditions rejected", all_rejected)
    untouched = (
        pipeline.text(probe) == snap[0]
        and index.serialize(probe["index"]) == snap[1]
        and probe["stats"] == snap[2]
        and probe["cache"].stats() == snap[3]
        and probe["meter"].ops == snap[4]
    )
    check("rejections leave stats/bytes/cache/meter untouched", untouched)

    # serialize roundtrip: 20 conditions identical, re-serialization byte-equal
    data = index.serialize(state["index"])
    rebuilt = index.deserialize(data)
    check("re-serialization is byte-identical", index.serialize(rebuilt) == data)
    rt_state = pipeline.build(batch, capacity=8)
    rt_state["index"] = rebuilt
    rt_ok = all(
        [h["id"] for h in pipeline.search(rt_state, sp)["hits"]]
        == [h["id"] for h in reference(batch, sp)]
        for sp in specs
    )
    check("roundtrip answers identical for 20 conditions", rt_ok)

    # rebuild determinism: same bytes and same rendered text
    a = pipeline.build(batch, capacity=8)
    b = pipeline.build(batch, capacity=8)
    check("two builds: identical bytes",
          index.serialize(a["index"]) == index.serialize(b["index"]))
    check("two builds: identical summary text", pipeline.text(a) == pipeline.text(b))

    # second identical batch of queries costs < 5% of the first.
    # The resident set must fit the cache, mirroring the benchmark scenario.
    warm_specs = specs[:8]
    warm = pipeline.build(batch, capacity=8)
    before = warm["meter"].ops
    for sp in warm_specs:
        pipeline.search(warm, sp)
    first_cost = warm["meter"].ops - before
    before = warm["meter"].ops
    second_answers = [pipeline.search(warm, sp)["hits"] for sp in warm_specs]
    second_cost = warm["meter"].ops - before
    ratio = second_cost / first_cost if first_cost else 0.0
    check("repeat query cost < 5%% (ratio %.3f)" % ratio, ratio < 0.05)
    repeat_ok = all(ans == reference(batch, sp) for ans, sp in zip(second_answers, warm_specs))
    check("repeat answers identical", repeat_ok)

    # LRU eviction: a cache smaller than the working set still answers
    # correctly after evictions, and residents never exceed capacity.
    tiny = pipeline.build(batch, capacity=2)
    tiny_ok = True
    for i in range(12):
        sp = specs[i % 5]
        ans = pipeline.search(tiny, sp)["hits"]
        if ans != reference(batch, sp):
            tiny_ok = False
        if len(tiny["cache"]._data) > 2:
            tiny_ok = False
    check("LRU eviction stays correct and bounded", tiny_ok)

    # empty batch edge cases
    empty = pipeline.build([], capacity=0)
    check("empty batch summary", pipeline.summarize(empty)["accepted"] == 0)
    check("empty batch serialize roundtrip",
          index.serialize(index.deserialize(index.serialize(empty["index"])))
          == index.serialize(empty["index"]))

    print()
    if failures:
        print("%d FAILURES: %s" % (len(failures), failures))
        return 1
    print("all extra checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
