# Keeping HTTP/2 bodies under load: pktvars vs file-store on Suricata 7.0.15

Question: we commit to at least 1000 and at most 5000 requests per second. Is
it cheaper to keep HTTP/2 bodies with pcre captures into alert `pktvars` or with
file-store, and does either hold at that rate?

**Short answer:** pktvars is the cheaper way, but 5000 req/s is not safe to
promise yet. With 8 workers on a Linux server it is close when the traffic is
spread over many connections and the capture ring is enlarged; with few
connections transactions are lost with or without keeping bodies. See
[8 workers on a Linux server](#8-workers-on-a-linux-server-2026-12-24).

## Setup (2026-12-18)

- Suricata `cybereyes/suricata:7.0.15` with this branch's `configs/suricata.yaml`
  and `configs/rules` (the production config: `dump-all-headers: both`, alert
  `metadata: yes`, all HTTP rule families), `--cpus 2`, af-packet on nginx's
  `eth0` with 2 worker threads (the sensor runs 2 workers on `cpus: 2.0`).
  The config loads on 7.0.15; 3 rules using 8.0-only HTTP event names fail.
- nginx (`nginx:alpine`) serves h2c on :8080. GET: `page.html` 8 KB,
  `list.json` 40 KB, `app.js` 120 KB (all three gzip, each response made unique
  with `$request_id`), `img.png` 30 KB random bytes, `tiny.txt` 3 bytes.
  POST `/api`: a 2048-byte JSON body, proxied so nginx reads it before answering.
- h2load (nghttp2 1.69, `h2load.Dockerfile`): 80 % GET, 20 % POST, 100 req/s
  per connection, 10 concurrent streams per connection, 45 s. 1000 req/s is
  10 connections, 2500 is 25, 5000 is 50; 0.27, 0.68 and 1.38 Gbps.
- Modes:
  - `baseline`: the production config.
  - `pktvars`: plus `http.request_body` / `http.response_body` pcre captures of
    the first 5120 / 1024 bytes (the rules from issue #75).
  - `filestore`: plus file-store v2 for every HTTP/2 body in both directions
    (`filestore; noalert;`) and the `files` EVE type.

**This is Docker Desktop on a Mac (8 CPUs shared by nginx, h2load and
Suricata, capture on a veth), not a sensor.** The comparison between modes holds;
the absolute capacity does not carry over. Each point was run once; the one
point run twice (baseline at 5000) differed a lot.

## Results

| mode | req/s | HTTP/2 tx logged | Suricata CPU avg / max (of 200 %) | kernel drops | gaps | EVE MB/s | EVE bytes per request | file-store |
|---|---|---|---|---|---|---|---|---|
| baseline | 1000 | 45 050 of 45 000 sent | 67 / 78 | 0 | 0 | 0.92 | 920 | - |
| pktvars | 1000 | 45 050 | 71 / 84 | 0 | 0 | 3.89 | 3 889 | - |
| filestore | 1000 | 45 050 | 66 / 84 | 0 | 0 | 2.29 | 2 285 | 21 604 files, 1.2 GB (27 MB/s) |
| baseline | 2500 | 112 625 of 112 500 | 94 / 129 | 0 | 0 | 2.30 | 920 | - |
| pktvars | 2500 | 112 650 | 98 / 115 | 0 | 0 | 10.15 | 4 058 | - |
| filestore | 2500 | 112 635 | 147 / 204 | 0 | 0 | 5.71 | 2 285 | 54 012 files, 3.0 GB (67 MB/s) |
| baseline | 5000 | **180 561** of 225 013 | 177 / 211 | 17 | 11 | 3.69 | 739 | - |
| baseline (again) | 5000 | **101 664** of 225 020 | 105 / 182 | 16 862 | 31 | 2.07 | 413 | - |
| pktvars | 5000 | **131 069** of 224 946 | 150 / 212 | 7 512 | 29 | 12.42 | 2 484 | - |
| filestore | 5000 | **6 661** of 224 992 | 70 / 154 | 36 438 | 50 | 0.33 | 65 | 3 121 files |

(Logged tx count a few more than requests: the stream-0 SETTINGS / GOAWAY
transactions.)

### At 1000 and 2500 req/s all three modes keep up

No drops, no gaps, every transaction logged. pktvars costs about the same CPU
as the baseline; file-store costs much more at 2500 (avg 147 %, peaks at the
2-CPU limit).

### At 5000 req/s (1.38 Gbps here) even the baseline loses transactions

Suricata saturates its 2 CPUs, the capture ring drops packets, and **one gap on
an HTTP/2 connection ends the parsing of that connection**: in the second
baseline run every connection with `tcp.tc_gap: true` in its flow record has
438 to 528 http events, every one without a gap has all 4503. A browser keeps
one HTTP/2 connection for the whole session, so a single dropped packet loses
everything after it, where HTTP/1.1 would lose one transaction. File-store loses
far more (3 % logged); pktvars (58 %) is within the spread of the two baseline
runs (45 % and 80 %), so these runs do not show that it is worse. With file-store,
Suricata's CPU stays low because it stops parsing the broken connections.

So on 2 CPUs here the limit is between 2500 and 5000 req/s for this traffic
mix even without keeping bodies; whether the sensor reaches 5000 has to be
measured on the sensor with its real traffic (header size and body size decide
the cost, not the request count alone).

### pktvars vs file-store

- **EVE volume**: pktvars ×4.2 per request (920 → 3 889 bytes at 1000 req/s:
  each body alert repeats the whole `http` object with all headers);
  file-store ×2.5 in EVE (`fileinfo` also carries the `http` object) **plus the
  bodies on disk**: 27 MB/s at 1000 req/s, 67 MB/s at 2500, one file per
  distinct body (21 604 files in 45 s at 1000 req/s), to be shipped and deleted.
- **CPU**: pktvars close to the baseline; file-store clearly higher.
- **Capture length on 7.0.15**: every pktvars value had the expected length
  (2048-byte POST body whole; 1024 bytes of each response, decompressed for
  gzip). Bodies arriving in many packets did not give shorter captures here.
- **Binary bodies in pktvars are lossy**: non-printable bytes become `.`
  (the `img.png` capture starts `y.\`..PV....-...`); the length is kept.
- **pktvars can carry another stream's body.** `metadata.pktvars` holds the
  captures of the whole packet. When one packet carries DATA of several HTTP/2
  streams, an alert carries 2 to 5 values, some of them other streams' bodies:

  | req/s | response alerts with more than one value | request alerts |
  |---|---|---|
  | 1000 | 31 of 45 000 (0.07 %) | 6 of 9 000 |
  | 2500 | 1 823 of 112 525 (1.6 %) | 1 630 of 22 505 (7.2 %) |

  In a 1000 req/s run checked for it, 123 response alerts had another stream's
  body as their **first** value (e.g. `tiny.txt`'s `ok\n` under `/s/page.html`).
  This check only compares lengths, so 123 is a lower bound, and it cannot prove
  that the alert's own value is always among them. Nothing in the alert says
  which value is its own.

## 8 workers on a Linux server (2026-12-24)

Same traffic and rules, `WORKERS=8 CPUS=8`, 5000 req/s (1.36 Gbps) for 30 s, on
a shared test server (2 × Xeon E5-2686 v4, 72 logical CPUs, load average 40 to 58
from other services during the runs). Still a Docker veth, not a physical NIC.

Share of the requests that were logged, one value per run:

| connections | mode | ring-size | logged | kernel drops |
|---|---|---|---|---|
| 50 | baseline | not set | 100 %, 100 % | 0, 0 |
| 50 | pktvars | not set | 100 %, 75 %, 98 %, 79 %, 73 % | 0, 5 498, 3, 559, 2 852 |
| 50 | pktvars | 100000 | 100 %, 100 %, 98 % | 0, 0, 57 |
| 5 | baseline | not set | 60 %, 82 % | 20 109, 5 247 |
| 5 | pktvars | not set | 61 %, 23 %, 43 % | 27 571, 18 553, 8 818 |
| 5 | pktvars | 100000 | 44 %, 66 % | 341 400, 236 505 |

- **The default capture ring is too small.** `configs/suricata.yaml` sets no
  `ring-size`, so Suricata derives it from `max-pending-packets` (30720) and the
  number of workers: with 8 workers the log shows 7 695 packets (12 MB) each.
  More workers means a smaller ring for each. The drops come in a short burst
  (many connections stop at the same transaction count) while no worker is busy
  all the time. With 50 connections at most 0.14 % of the packets were dropped,
  but each gap ends an HTTP/2 connection. `ring-size: 100000` (162 MB per worker) removed most of it.
  What causes the bursts was not determined.
- **The load is not spread evenly.** `cluster_flow` keeps a connection on one
  worker. In the 50-connection runs that logged everything Suricata used about
  4 CPUs in total, with the busiest worker at 79 to 97 % and the idlest at 17 to
  41 %; in the 98 % run with the large ring two workers were full. With
  5 connections at most 5 workers get traffic, so adding workers cannot help,
  and the larger ring did not either.
- **Few connections make pktvars ambiguous.** More streams share a packet, so
  more alerts carry several values:

  | connections | response alerts with more than one value | request alerts |
  |---|---|---|
  | 50 | 0.2 to 0.8 % | up to 0.2 % |
  | 5 | 8 to 9 % | 81 to 98 % |

- pktvars wrote about 20 MB/s of EVE when everything was logged (1.7 TB a day);
  the baseline 4.6 MB/s.
- Not tested here: 2500 req/s, more than 8 workers, `threaded: yes`, a large ring
  with the baseline. 1000 req/s ran only once, for 10 s (all logged).

## Conclusion

- At 1000 req/s (and 2500 here) both ways work; **pktvars is the cheaper one**
  (CPU near the baseline, no files), at 4× the EVE volume, if a body prefix is
  enough and the ~1 % misattributed captures and lossy binary bodies are
  acceptable or handled (for example: drop alerts with more than one value).
- File-store is needed only for whole bodies, and costs CPU and disk.
- **5000 req/s is not a question of the body method**: the baseline already
  breaks on 2 CPUs, and on HTTP/2 a drop loses the rest of the connection. Size
  the sensor (CPUs, workers, `ring-size`) on real traffic first, and find out how
  many HTTP/2 connections carry it: a proxy or load balancer in front may use
  only a few.

## Running

```bash
./bench.sh MODE RATE [DURATION]     # MODE: baseline | pktvars | filestore
./bench.sh pktvars 1000 45
WORKERS=8 RING=100000 ./bench.sh pktvars 5000 30                     # 50 connections
WORKERS=8 RING=100000 RPS_PER_CONN=1000 ./bench.sh pktvars 5000 30   # 5 connections
```

Pulls `nginx:alpine` and builds `h2load:local` (Alpine + nghttp2). Each run
appends a row to `results/runs.tsv`; `results/<tag>/<mode>-<rate>-w<workers>-c<connections>[-ring<size>]/` holds the
h2load output, the CPU samples and `analysis.json` (EVE counts and bytes,
pktvars lengths per URL and values per alert, engine counters, per-flow http
counts with the flow's gap flags, file-store totals). Suricata logs go to a
Docker volume and are deleted after `analyze.py` has read them.
