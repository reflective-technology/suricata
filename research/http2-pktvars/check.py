#!/usr/bin/env python3
"""Pair pktvars values with their alerts and report capture lengths.

usage: check.py LOG_DIR
Alerts of one rule for one packet (same flow_id, timestamp, signature_id) all
carry the values of the whole packet. In log order, alert k owns value k counted
from the end. Exits 1 if a multi-* case does not follow that.
"""
import glob
import json
import os
import sys

NAMES = {9990030: "reqbody", 9990031: "respbody"}
groups = {}
for path in sorted(glob.glob(os.path.join(sys.argv[1], "eve*.json"))):
    with open(path) as f:
        for line in f:
            e = json.loads(line)
            if e["event_type"] == "alert" and e["alert"]["signature_id"] in NAMES:
                key = (e["flow_id"], e["timestamp"], e["alert"]["signature_id"])
                groups.setdefault(key, []).append(e)

bad = 0
if not groups:
    sys.exit("no pktvars alerts")
for (_, _, sid), alerts in groups.items():
    name = NAMES[sid]
    values = [v[name] for v in alerts[0]["metadata"]["pktvars"] if name in v]
    urls = [a["http"]["url"] for a in alerts]
    if not urls[0].startswith("/multi-"):
        print("%-28s %-8s %5d chars  %r" % (urls[0], name, len(values[0]), values[0][:40]))
        continue
    owners = ["/%s/%s" % tuple(v.split("-", 1)[1].rsplit("-", 1)) for v in values]
    ok = owners[::-1][:len(urls)] == urls
    bad += not ok
    print("%-28s %-8s %2d alerts, %2d values: from the end %s, same order %s" % (
        urls[0].rsplit("/", 1)[0], name, len(urls), len(values), "OK" if ok else "WRONG",
        "OK" if owners == urls else "wrong"))
sys.exit(1 if bad else 0)
