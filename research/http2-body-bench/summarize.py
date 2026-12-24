#!/usr/bin/env python3
"""Combine h2load output, sampled CPU and analysis.json of one run.

usage: summarize.py RUN_DIR MODE RATE DURATION WORKERS CONNECTIONS
Prints a short report and appends one row to results/runs.tsv.
"""
import json
import os
import re
import sys

out, mode, rate, duration = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
workers, conns = int(sys.argv[5]), int(sys.argv[6])
a = json.load(open(os.path.join(out, "analysis.json")))


def h2load(name):
    text = open(os.path.join(out, name)).read()
    m = re.search(r"requests: (\d+) total, (\d+) started, (\d+) done, (\d+) succeeded, (\d+) failed, (\d+) errored", text)
    rps = re.search(r"finished in [\d.]+\w+, ([\d.]+) req/s", text)
    return {"done": int(m.group(3)) if m else 0, "succeeded": int(m.group(4)) if m else 0,
            "failed": int(m.group(5)) if m else 0, "rps": float(rps.group(1)) if rps else 0.0}


def worker_cpu():
    """Busy % of one CPU per worker thread over the load (100 ticks per second)."""
    def ticks(name):
        t = {}
        for line in open(os.path.join(out, name)):
            m = re.match(r"(\d+) \((.*)\) (.*)", line)
            if m and m.group(2).startswith("W#"):
                rest = m.group(3).split()
                t[m.group(1)] = int(rest[11]) + int(rest[12])  # utime + stime
        return t
    before, after = ticks("threads-before.txt"), ticks("threads-after.txt")
    return sorted((round((v - before.get(k, 0)) / duration) for k, v in after.items()), reverse=True)


get, post = h2load("h2load-get.txt"), h2load("h2load-post.txt")
cpu = []
for line in open(os.path.join(out, "cpu.txt")):
    line = line.strip().rstrip("%")
    try:
        cpu.append(float(line))
    except ValueError:
        pass
busy = [c for c in cpu if c > 1.0] or [0.0]
st = a["stats"]
kp, kd = st.get("capture.kernel_packets") or 0, st.get("capture.kernel_drops") or 0
row = {
    "mode": mode, "rate": rate, "workers": workers, "connections": conns,
    "achieved_rps": round(get["rps"] + post["rps"]),
    "requests": get["succeeded"] + post["succeeded"],
    "failed": get["failed"] + post["failed"],
    "suricata_cpu_avg_pct": round(sum(busy) / len(busy)),
    "suricata_cpu_max_pct": round(max(busy)),
    "worker_cpu_pct": worker_cpu(),
    "kernel_packets": kp, "kernel_drops": kd,
    "drop_pct": round(100.0 * kd / (kp + kd), 3) if kp + kd else None,
    "reassembly_gap": st.get("tcp.reassembly_gap"),
    "segment_memcap_drop": st.get("tcp.segment_memcap_drop"),
    "http2_tx": st.get("app_layer.tx.http2"),
    "eve_mb": round(a["eve_bytes"] / 1e6, 1),
    "eve_mb_per_s": round(a["eve_bytes"] / 1e6 / duration, 2),
    "eve_bytes_per_request": round(a["eve_bytes"] / max(1, get["succeeded"] + post["succeeded"])),
    "alerts": a["events"].get("alert", 0),
    "fileinfo": a["events"].get("fileinfo", 0),
    "filestore_files": a["filestore"]["files"],
    "filestore_mb": round(a["filestore"]["bytes"] / 1e6, 1),
    "reqbody": a["pktvars"]["reqbody"],
    "respbody": a["pktvars"]["respbody"],
}
print(json.dumps(row, indent=1))
summary = os.path.join(os.path.dirname(os.path.dirname(out)), "runs.tsv")
cols = [k for k in row if k not in ("reqbody", "respbody")] + ["reqbody_alerts", "reqbody_short", "respbody_alerts", "respbody_short"]
vals = [row[k] for k in cols[:-4]] + [row["reqbody"]["alerts"], row["reqbody"]["short"],
                                       row["respbody"]["alerts"], row["respbody"]["short"]]
new = not os.path.exists(summary)
with open(summary, "a") as f:
    if new:
        f.write("\t".join(cols) + "\n")
    f.write("\t".join(str(v) for v in vals) + "\n")
