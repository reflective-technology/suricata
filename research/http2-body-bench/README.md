# Keeping HTTP/2 bodies under load: pktvars vs file-store on Suricata 7.0.15

Question: we commit to at least 1000 and at most 5000 requests per second. Is
it cheaper to keep HTTP/2 bodies with pcre captures into alert `pktvars` or with
file-store, and does either hold at that rate?

**Short answer:** pktvars is the cheaper way, but 5000 req/s is not safe to
promise yet. All runs up to "2500 req/s with the large ring" also paid for one
rule of ours, `sid:9103007`: its `filemagic` costs about 2 ms per 2 KB POST.
Without that rule, with 8 workers and an enlarged capture ring on a Linux
server, 2500 req/s was logged completely over 5 connections too. 5000 req/s was
mostly complete over 50 connections and still lost transactions over 5. See
[Cause: `filemagic` in sid 9103007](#cause-filemagic-in-sid-9103007).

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
  that the alert's own value is always among them. The values can be paired by
  their position, see [`../http2-pktvars`](../http2-pktvars/README.md).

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
- **With few connections most request alerts carry several values**, because more
  streams share a packet. They have to be paired by position
  ([`../http2-pktvars`](../http2-pktvars/README.md)):

  | connections | response alerts with more than one value | request alerts |
  |---|---|---|
  | 50 | 0.2 to 0.8 % | up to 0.2 % |
  | 5 | 8 to 9 % | 81 to 98 % |

- pktvars wrote about 20 MB/s of EVE when everything was logged (1.7 TB a day);
  the baseline 4.6 MB/s.
- Not tested here: more than 8 workers, `threaded: yes`, a large ring with the
  baseline at 5000. 1000 req/s ran only once, for 10 s (all logged).

### 2500 req/s with the large ring

Same server and setup, `RING=100000`, 0.68 Gbps, load average 40 to 52:

| connections | mode | duration | logged | kernel drops |
|---|---|---|---|---|
| 50 | pktvars | 30 s | 100 %, 100 %, 100 % | 0, 0, 0 |
| 50 | pktvars | 90 s | 100 % | 0 |
| 5 | pktvars | 30 s | 100 %, 85 %, 87 % | 0, 58 844, 41 181 |
| 5 | baseline | 30 s | 100 %, 100 % | 0, 0 |
| 5 | baseline | 90 s | **75 %** | 27 038 |
| 5, one stream at a time (`STREAMS=1`) | baseline | 30 s | 94 % | 27 711 |

- **50 connections hold.** About 2.4 to 2.7 CPUs in the 30 s runs; over 90 s the
  CPU of the workers did not grow. EVE is about 10 MB/s (0.86 TB a day). Alerts
  with several values are rare: 50 of 225 000 response alerts in the 90 s run.
- **With 5 connections one worker is full**, with the baseline too, while the
  others are at 25 to 60 % or idle. The large ring then only delays the loss: the
  baseline looks fine for 30 s and loses two connections in the 90 s run. A short
  run with a large ring can hide an overloaded worker, so look at
  `worker_cpu_pct` as well as the drops.
- **The POST connection is the expensive one**: in the baseline 30 s runs,
  5 connections landed on 4 workers at about 100, 50, 27 and 27 %, which fits two
  GET connections sharing the 50 % worker and the POST connection (500 req/s of
  2048-byte bodies) filling one alone, with a tenth of the packets of a GET
  connection. Concurrent streams are not the reason (`STREAMS=1` loses data too);
  the next section has the cause.
- With 5 connections practically every request alert (over 99.9 %) and 6 to 9 %
  of the response alerts carry more than one value.

### Cause: `filemagic` in sid 9103007

`configs/rules/upload.rules` sid 9103007 (image file name but not image content)
uses `filemagic:!"image"`. The cost shows on plain JSON POSTs that have no image
file name, so the file type is evidently looked up for request bodies whether or
not the rest of the rule could match. One POST connection (5000 requests) replayed
from a pcap, single thread, engine time:

| rules loaded | 2 KB JSON body | 21-byte body | GET |
|---|---|---|---|
| all 8260 | 9.9 s, 10.5 s | 1.2 s | 1.0 s |
| only 9103007 | **10.7 s** | - | - |
| all except 9103007 | **1.5 s** | 1.2 s | 1.0 s |
| none | 0.7 s | - | - |

About 2 ms per POST, so one worker is full at about 500 POST/s, whatever the
number of connections. The content of the body does not matter much (random words:
11.2 s, without the rule 1.3 s). `main` (7.x) does not have this rule.

Live runs again without 9103007 (8 workers, `RING=100000`, load average 48 to 63):

| req/s | connections | mode | duration | with 9103007 | without |
|---|---|---|---|---|---|
| 2500 | 5 | baseline | 90 s | 75 % | **100 %** |
| 2500 | 5 | pktvars | 30 s / 90 s | 100 %, 85 %, 87 % (30 s) | **100 %** (90 s) |
| 5000 | 50 | pktvars | 30 s | 100 %, 100 %, 98 % | 93 %, 100 % |
| 5000 | 50 | pktvars | 90 s | - | **100 %** |
| 5000 | 5 | pktvars | 30 s | 44 %, 66 % | 71 %, 45 % |

- At 5000 req/s over 50 connections Suricata needs 1.8 to 2.5 CPUs instead of
  about 4, and the busiest worker is at 37 to 53 % instead of 86 to 100 %.
- The 93 % run dropped only 12 packets, on workers that were not busy: 7 gaps
  ended 7 connections. What stalls the capture is not known; the other services
  on the server may play a part.
- 5000 req/s over 5 connections still fails: a GET connection at 1000 req/s takes
  about half a worker, and several can land on the same one.
- Removing the rule does not change the alerts with several values: with 5 connections 98 %
  or more of the request alerts still carry more than one value. Over
  50 connections at 5000 req/s it was 0.4 to 5.4 % of the response alerts, more
  than in the runs with the rule.
- The rule is still in `configs/rules`. Not tried yet: matching the JPEG, PNG and
  GIF file headers instead of `filemagic`.

## Conclusion

- **Rewrite or disable sid 9103007 before sizing anything**; it costs more than
  all other rules together on POSTs of this size.
- At 1000 and 2500 req/s both ways work when many connections share the load
  (pktvars at 2500 also over 5 connections without 9103007); **pktvars is the
  cheaper one** (CPU near the baseline, no files), at 4× the EVE volume, if a body
  prefix is enough and losing binary and non-ASCII bytes is acceptable. Alerts
  with several values need the pairing in
  [`../http2-pktvars`](../http2-pktvars/README.md); dropping them would lose nearly
  every request body when few busy connections carry the load.
- File-store is needed only for whole bodies, and costs CPU and disk.
- **5000 req/s is not a question of the body method**: the baseline already
  breaks on 2 CPUs, and on HTTP/2 a drop loses the rest of the connection. Size
  the sensor (CPUs, workers, `ring-size`) on real traffic first, and find out how
  many HTTP/2 connections carry it: a proxy or load balancer in front may use
  only a few. The rate on a single connection is a limit of its own that
  more workers do not lift.

## Running

```bash
./bench.sh MODE RATE [DURATION]     # MODE: baseline | pktvars | filestore
./bench.sh pktvars 1000 45
WORKERS=8 RING=100000 ./bench.sh pktvars 5000 30                     # 50 connections
WORKERS=8 RING=100000 RPS_PER_CONN=1000 ./bench.sh pktvars 5000 30   # 5 connections
WORKERS=8 RING=100000 RPS_PER_CONN=50 ./bench.sh pktvars 2500 90     # 50 connections
```

Pulls `nginx:alpine` and builds `h2load:local` (Alpine + nghttp2). Each run
appends a row to `results/runs.tsv`; `results/<tag>/<mode>-<rate>-w<workers>-c<connections>[-ring<size>]/` holds the
h2load output, the CPU samples and `analysis.json` (EVE counts and bytes,
pktvars lengths per URL and values per alert, engine counters, per-flow http
counts with the flow's gap flags, file-store totals). Suricata logs go to a
Docker volume and are deleted after `analyze.py` has read them.
