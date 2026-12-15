#!/usr/bin/env python3
"""Compare file-store output with the expected HTTP/2 response bodies.

usage: compare.py RESULTS_DIR   (holds expected.tsv and suricata/)
For each expected stream: is there a fileinfo event, was it stored, and does
the stored file equal the body as sent on the wire or as decoded.
"""
import csv
import hashlib
import json
import os
import sys

out = sys.argv[1]
log = os.path.join(out, "suricata")

with open(os.path.join(out, "expected.tsv")) as f:
    expected = list(csv.DictReader(f, delimiter="\t"))

events = []
with open(os.path.join(log, "eve.json")) as f:
    for line in f:
        events.append(json.loads(line))

by_type = {}
for e in events:
    by_type[e["event_type"]] = by_type.get(e["event_type"], 0) + 1
print("eve events:", ", ".join("%s=%d" % kv for kv in sorted(by_type.items())))
app_protos = sorted({e.get("app_proto", "-") for e in events if e["event_type"] == "fileinfo"})
print("fileinfo app_proto:", ", ".join(app_protos) or "-")

files = {}
for e in events:
    if e["event_type"] == "fileinfo":
        # HTTP/2 fileinfo has no filename in 7.0: key on the request URL
        files.setdefault(e.get("http", {}).get("url"), []).append(e)

rows = []
ok_all = True
for x in expected:
    found = files.get(x["path"], [])
    if not found:
        rows.append((x["case"], x["stream"], x["path"], x["encoding"], "no fileinfo", "", "", ""))
        ok_all = False
        continue
    fi = found[0]["fileinfo"]
    sha = fi.get("sha256", "")
    path = os.path.join(log, "filestore", sha[:2], sha)
    on_disk = ""
    if os.path.exists(path):
        with open(path, "rb") as f:
            on_disk = hashlib.sha256(f.read()).hexdigest()
    if sha == x["decoded_sha256"]:
        content = "decoded body"
    elif sha == x["wire_sha256"]:
        content = "wire (still encoded)"
    else:
        content = "MISMATCH"
    stored = "yes" if on_disk == sha and sha else "no"
    ok = content == "decoded body" and stored == "yes" and fi.get("state") == "CLOSED"
    ok_all &= ok
    rows.append((x["case"], x["stream"], x["path"], x["encoding"],
                 "%s/%s" % (fi.get("state"), "stored" if fi.get("stored") else "not stored"),
                 "%s/%s" % (fi.get("size"), x["decoded_size"]), content, "OK" if ok else "FAIL"))

header = ("case", "stream", "path", "encoding", "state", "size/expected", "content", "result")
widths = [max(len(str(r[i])) for r in rows + [header]) for i in range(len(header))]
for r in [header] + rows:
    print("  ".join(str(c).ljust(w) for c, w in zip(r, widths)))
print("ALL OK" if ok_all else "SOME FAILED")
sys.exit(0 if ok_all else 1)
