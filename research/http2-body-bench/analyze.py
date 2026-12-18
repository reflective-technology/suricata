#!/usr/bin/env python3
"""Summarize one Suricata run in place (runs in the Suricata image, Python 3.9).

usage: analyze.py LOG_DIR   -> JSON on stdout
- EVE (eve-*.json): bytes and event counts per event type, HTTP/2 transactions,
  and for the BENCH pktvars rules the length of each captured value
- stats (stats-*.json): the last record's capture, TCP and app-layer counters
- file-store: number of files and bytes
"""
import glob
import json
import os
import sys

log = sys.argv[1]
PKT_SIDS = {9990030: "reqbody", 9990031: "respbody"}
CAPS = {"reqbody": 5120, "respbody": 1024}
# the captured length a complete capture gives for each URL bench.sh requests:
# the 2048-byte POST body; min(cap, decoded size) for each response
EXPECTED = {
    "reqbody": {"/api": 2048},
    "respbody": {"/s/page.html": 1024, "/s/list.json": 1024, "/s/app.js": 1024, "/s/img.png": 1024,
                 "/s/tiny.txt": 3, "/api": 19},
}

events, bytes_by_type = {}, {}
eve_bytes = 0
http_versions = {}
per_flow = {}      # flow_id -> number of http events
flow_records = {}  # flow_id -> the flow event
pkt = {name: {"alerts": 0, "with_value": 0, "lengths": [], "short": 0, "per_url": {},
              "values_per_alert": {}, "first_value_wrong": 0, "own_value_missing": 0} for name in CAPS}
for path in sorted(glob.glob(os.path.join(log, "eve-*.json"))):
    with open(path, "rb") as f:
        for raw in f:
            eve_bytes += len(raw)
            e = json.loads(raw)
            t = e.get("event_type")
            events[t] = events.get(t, 0) + 1
            bytes_by_type[t] = bytes_by_type.get(t, 0) + len(raw)
            if t == "flow":
                flow_records[e["flow_id"]] = e
            if t == "http":
                per_flow[e["flow_id"]] = per_flow.get(e["flow_id"], 0) + 1
                v = e.get("http", {}).get("version") or e.get("http", {}).get("protocol")
                http_versions[str(v)] = http_versions.get(str(v), 0) + 1
            if t == "alert" and e["alert"]["signature_id"] in PKT_SIDS:
                name = PKT_SIDS[e["alert"]["signature_id"]]
                p = pkt[name]
                p["alerts"] += 1
                url = e.get("http", {}).get("url", "")
                hist = p["per_url"].setdefault(url, {})
                # an alert can carry the captures of other streams in the same packet
                values = [v[name] for v in e.get("metadata", {}).get("pktvars", []) if name in v]
                key = str(len(values))
                p["values_per_alert"][key] = p["values_per_alert"].get(key, 0) + 1
                want = EXPECTED[name].get(url)
                if values and want is not None and len(values[0]) != want:
                    p["first_value_wrong"] += 1
                if values and want is not None and all(len(v) != want for v in values):
                    p["own_value_missing"] += 1
                values = values[:1]  # below: the first value, as a consumer would read it
                for var in [{name: v} for v in values]:
                    if name in var:
                        n = len(var[name])
                        p["with_value"] += 1
                        p["lengths"].append(n)
                        hist[n] = hist.get(n, 0) + 1
                        p.setdefault("sample", {}).setdefault(url, var[name][:60])
                        if n < EXPECTED[name].get(url, 0):
                            p["short"] += 1


def summary(lengths, cap):
    if not lengths:
        return {}
    s = sorted(lengths)
    return {"min": s[0], "p50": s[len(s) // 2], "max": s[-1],
            "at_cap": sum(1 for x in s if x >= cap), "below_cap": sum(1 for x in s if x < cap)}


for name, p in pkt.items():
    p["length"] = summary(p.pop("lengths"), CAPS[name])
    # keep the 4 most common lengths per URL
    p["per_url"] = {u: dict(sorted(h.items(), key=lambda kv: -kv[1])[:4]) for u, h in p["per_url"].items()}

stats = {}
stats_files = sorted(glob.glob(os.path.join(log, "stats-*.json")))
last = None
for path in stats_files:
    with open(path) as f:
        for line in f:
            e = json.loads(line)
            if e.get("event_type") == "stats":
                last = e["stats"]
if last:
    def get(path):
        d = last
        for k in path.split("."):
            if not isinstance(d, dict) or k not in d:
                return None
            d = d[k]
        return d
    for k in ["uptime", "capture.kernel_packets", "capture.kernel_drops", "decoder.pkts", "decoder.bytes",
              "tcp.sessions", "tcp.reassembly_gap", "tcp.segment_memcap_drop", "tcp.stream_depth_reached",
              "tcp.pkt_on_wrong_thread", "app_layer.flow.http2", "app_layer.tx.http2", "detect.alert",
              "file_store.open_files", "flow.memuse", "tcp.reassembly_memuse", "http2.memuse",
              "app_layer.error.http2.parser", "app_layer.error.http2.internal"]:
        stats[k] = get(k)

files, file_bytes = 0, 0
for root, _, names in os.walk(os.path.join(log, "filestore")):
    if os.path.basename(root) == "tmp":
        continue
    for n in names:
        files += 1
        file_bytes += os.path.getsize(os.path.join(root, n))

flows = []
for fid, fe in flow_records.items():
    f = fe.get("flow", {})
    flows.append({"http_events": per_flow.get(fid, 0), "app_proto": fe.get("app_proto"),
                  "pkts": f.get("pkts_toserver", 0) + f.get("pkts_toclient", 0),
                  "state": f.get("state"), "reason": f.get("reason"),
                  "tcp": {k: v for k, v in fe.get("tcp", {}).items() if not k.startswith("tcp_flags")},
                  "exception_policy": fe.get("flow", {}).get("exception_policy")})
flows.sort(key=lambda x: x["http_events"])
json.dump({"flows": flows, "eve_bytes": eve_bytes, "events": events, "bytes_by_type": bytes_by_type,
           "http_versions": http_versions, "pktvars": pkt, "stats": stats,
           "filestore": {"files": files, "bytes": file_bytes}}, sys.stdout, indent=1)
