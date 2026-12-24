# How pktvars keeps HTTP/2 bodies (Suricata 7.0.15 and 8.0.7)

How a pcre capture of an HTTP/2 body ends up in an alert's `metadata.pktvars`,
which value belongs to which request, how much of the body is captured and what
is lost. From the 7.0.15 source and from replaying `make_pcap.py`'s capture on
7.0.15 and 8.0.7-rc8 (2026-12-24). Cost under load: `../http2-body-bench`.

```
alert http2 any any -> any any (msg:"h2 request body"; flow:to_server; http.request_body; pcre:"/^(?P<pkt_reqbody>.{1,5120})/s"; sid:30; rev:1;)
alert http2 any any -> any any (msg:"h2 response body"; flow:to_client; http.response_body; pcre:"/^(?P<pkt_respbody>.{1,1024})/s"; sid:31; rev:1;)
```

## What to do with this

- **Pair the values by position**, counted from the end (below). An alert with
  several values does not have to be dropped.
- **On 7.0.15 load at least one rule that uses `file.data`** with the capture
  rules, or bodies are cut short without any sign. The rules on this branch have
  such rules (`upload.rules`, `et-http.rules`).
- **Do not rely on pktvars for bodies in raw UTF-8.** Every non-ASCII byte
  becomes `.`; Chinese text cannot be recovered.

## Mechanism

1. The HTTP/2 parser decompresses DATA and hands the body to the file code;
   `http.request_body` and `http.response_body` inspect it from there.
2. A named group `(?P<pkt_NAME>...)` is a capture: `pkt_` is the fixed prefix, `NAME`
   the key in EVE. At most 8 captures per rule and 65535 bytes per value
   (`detect-pcre.c`).
3. When the whole rule matches, the value is appended to a list **on the packet**
   (`DetectFlowvarPostMatch`, `PktVarAdd`), not on the transaction or the alert.
4. Each alert of that packet writes the packet's whole list to
   `metadata.pktvars` (`EveAddPacketVars`), if the alert type has `metadata: yes`.

A rule fires once per transaction and direction, so later data is never added.

## Which value belongs to which alert

When bodies of several streams complete in one packet, each of its alerts carries
all the values:

- transactions are inspected oldest first, so the values are in ascending order;
- alerts of one rule are sorted by `tx_id` **descending** before they are written
  (`AlertQueueSortHelper`).

| alert, in log order | `pktvars` | its own value |
|---|---|---|
| stream 5 | 1, 3, 5 | last |
| stream 3 | 1, 3, 5 | second from the end |
| stream 1 | 1, 3, 5 | third from the end |

**Rule: group the alerts by `flow_id`, `timestamp` and `signature_id`. In log
order, alert k of the group owns value k of that name, counted from the end.**

It held for every packet with 1 to 20 streams, with DATA frames out of stream
order too, on both versions, and for 4000 GETs from nginx on 7.0.15 (2 connections,
20 concurrent streams; only 8 of those packets carried more than one value).

Conditions:

- The consumer has to keep the order of the alerts in the log.
- `packet-alert-max` (default 15) limits the alerts of a packet, all rules
  together. With 20 streams, 15 alerts are written, for the newest streams, and
  the 5 oldest values have no alert. Counting from the end still works.
  `stats.detect.alert_queue_overflow` counts the lost alerts.
- Not checked: thresholds or suppression on the capture rules, which remove alerts
  but not values, and several captures under one name.

## How much is captured

Limit of the test rules raised to 60000 characters, same result for requests and
responses:

| body | DATA frame size | 7.0.15, capture rules only | 7.0.15 with a `file.data` rule | 8.0.7 |
|---|---|---|---|---|
| 800 | 100 | **100** | 800 | 800 |
| 20 000 | 100 | **1 300** | 20 000 | 20 000 |
| 20 000 | 1 000 | **1 000** | 20 000 | 20 000 |
| 20 000 | 16 384 | **16 384** | 20 000 | 20 000 |
| 70 000 | 16 384 | **16 384** | 32 768 | 32 768 |

- Normally the engine waits until the body is complete or 32 768 bytes have
  arrived, then inspects once. So 32 768 bytes is the most seen here, whatever
  the regex allows.
- On 7.0.15 these sizes are only set up when a rule uses `file.data`
  (`SetupDetectEngineConfig` in `detect-file-data.c`). Without one the minimum is 0
  and the rule matches on the first piece that arrives.
- Nothing marks a value as cut. A value as long as the regex limit may be longer
  in reality; a shorter one is complete only if the engine waited for the body.

## What the value looks like

| body | value |
|---|---|
| `{"name":"王小明","id":42}` | `{"name":".........","id":42}` |
| `{"name":"\u738b\u5c0f\u660e","id":42}` | unchanged |
| tab, NUL, 0xFF | `.` each |
| CR, LF | kept |

Same on both versions. There is no base64 variant of pktvars.

## Other limits

- A request without a body gives no alert. Start from the `http` events and join
  the alerts by `flow_id` + `http.http2.stream_id`.
- Request and response are two alerts, each with the whole `http` object: about 4
  times the EVE volume of the `http` events alone.
- After a gap Suricata stops parsing the HTTP/2 connection, so later bodies are
  missing (`../http2-body-bench`).
- `Content-Encoding: deflate` is not decompressed properly (`../http2-filestore`);
  not tested with pktvars.

## Running

```bash
./run.sh                                                             # 7.0.15
IMAGE=public.ecr.aws/zuin/cybereyes/suricata:8.0.7-rc8 ./run.sh
```

Needs Docker, and scapy to build `out/pktvars.pcap`. Exits 1 if the pairing rule
does not hold; the capture lengths are only printed. The nginx check was a
one-off and is not part of the script.
