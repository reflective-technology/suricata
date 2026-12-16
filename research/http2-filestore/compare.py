#!/usr/bin/env python3
"""Compare file-store output with the expected HTTP/2 response bodies.

usage: compare.py RESULTS_DIR [DETECT_ONLY]   (RESULTS_DIR holds expected.tsv and suricata/)
Each fileinfo event is paired with its http event (HTTP/2: flow_id +
stream_id, HTTP/1: flow_id + tx_id; see pair.py); the paired http event's URL
and stream id say which expected body it is. Then: was it stored, and does
the stored file equal the body as sent on the wire or as decoded.
"""
import csv
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pair import pair_files, stream_id  # noqa: E402

out = sys.argv[1]
detect_only = len(sys.argv) > 2 and sys.argv[2] == "1"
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

# fileinfo -> http event (pair.py); the http event names the body
files = {}
pairs = pair_files(events)
problems = [(fi, p) for fi, _, p in pairs if p]
print("fileinfo paired with its http event: %d of %d"
      " (HTTP/2 by flow_id + stream_id, HTTP/1 by flow_id + tx_id; tx_id agrees where both have it)"
      % (len(pairs) - len(problems), len(pairs)) if not problems else
      "fileinfo pairing problems: %d of %d" % (len(problems), len(pairs)))
for fi, p in problems:
    print("  %s: %s" % (fi.get("http", {}).get("url"), p))
for fi, h, p in pairs:
    if h is not None and p is None:
        files.setdefault((h["http"].get("url"), str(stream_id(h))), []).append(fi)

rows = []
ok_all = True
for x in expected:
    found = files.get((x["path"], x["stream"]), [])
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

hits = {}
for e in events:
    if e["event_type"] == "alert" and e["alert"]["signature"].startswith("det "):
        _, proto, kw, name, stream, pos = e["alert"]["signature"].split()
        hits.setdefault((name, stream, proto, kw), set()).add(pos)

if detect_only:
    print("file-store off: no stored bodies to compare")
    ok_all = True
else:
    header = ("case", "stream", "path", "encoding", "state", "size/expected", "content", "result")
    widths = [max(len(str(r[i])) for r in rows + [header]) for i in range(len(header))]
    for r in [header] + rows:
        print("  ".join(str(c).ljust(w) for c, w in zip(r, widths)))
    print("ALL OK" if ok_all else "SOME FAILED")

# Detection: which body markers (HEAD / MID / TAIL) each rule keyword matched
print()
with open(os.path.join(log, "console.txt")) as f:
    for line in f:
        if "rules successfully loaded" in line or line.startswith("Error") or "error" in line.lower():
            print(line.rstrip())
groups = [(p, k) for p in ("http", "http2") for k in ("file.data", "http.response_body")]
drows = []
for x in expected:
    row = [x["case"], x["stream"], x["encoding"]]
    for proto, kw in groups:
        got = hits.get((x["case"], x["stream"], proto, kw), set())
        row.append("".join(p[0] if p in got else "-" for p in ("HEAD", "MID", "TAIL")))
    drows.append(row)
dheader = ["case", "stream", "encoding"] + ["%s %s" % g for g in groups]
widths = [max(len(str(r[i])) for r in drows + [dheader]) for i in range(len(dheader))]
print("detection (H/M/T = marker at body head / middle / tail matched):")
for r in [dheader] + drows:
    print("  ".join(str(c).ljust(w) for c, w in zip(r, widths)))
sys.exit(0 if ok_all else 1)
