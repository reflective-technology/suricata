# h2c-shipper

Adds request and response bodies to the cleartext HTTP/2 (h2c) transactions of a
sensor. HTTP/1.1 is not touched. One program, two modes:

| Command | Reads | Writes | Runs |
|---|---|---|---|
| `h2c-shipper` | a Valkey list | EVE `http` events to another list | in its own container, for sensors that ship EVE through Valkey |
| `h2c-shipper syslog` | EVE files | the messages of `http_custom.lua` over TCP | inside the sensor image, see [Syslog mode](#syslog-mode) |

The rest of this page is about the Valkey mode, except for that section.

```
Suricata ─ list suricata-h2 ─→ h2c-shipper ─ list suricata ─→ Logstash (pcap_eve)
  http2 events + alerts           one http event per transaction,
  of the capture rules            with request_body / response_body
```

Suricata only writes HTTP/2 bodies into the alerts of a capture rule, and one
alert can carry the bodies of several requests. The shipper finds each request's
own body, puts it into the transaction's event and makes that event look like an
HTTP/1.1 one:

- `http.request_body`, `http.response_body`: the captured start of the body.
  Absent when there is none.
- `http.hostname` and a `Host` header, from `:authority`.
- Pseudo-headers, connection events (stream 0) and `metadata.pktvars` removed. The
  last one holds the bodies of other requests in the same packet.
- `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie` and passwords
  become `[REDACTED]`.

HTTP/1 events and lines that are not JSON pass through unchanged. Other event types
and other rules' alerts are dropped.

## Setup

Start the shipper and change Logstash **before** Suricata.

**1. Shipper**, in the network of the Valkey container. Run exactly one per input list.

```yaml
  h2c-shipper:
    build: ./h2c-shipper
    environment:
      - VALKEY_ADDR=valkey-suricata:6379
    networks:
      - cybereyes-pub
    restart: unless-stopped
```

**2. Logstash**, `214_pcap_eve_filter.conf`, in the `copy` block:

```
      "[eve][http][request_body]"  => "raw_request_body"
      "[eve][http][response_body]" => "raw_response_body"
```

**3. Suricata**: mount `h2-body.rules` as `/etc/suricata/rules/h2-body.rules`, **not
read-only**: the image's entrypoint changes the owner of everything below `/etc/suricata`
and exits when it cannot, so the container would restart forever. Then in
`suricata.yaml` replace the HTTP/2 eve-log with two, one for the transactions and one
for the alerts:

```yaml
  - eve-log:
      enabled: yes
      filetype: redis
      redis:
        server: 127.0.0.1
        port: 6379
        mode: rpush
        key: suricata-h2
        async: true
      types:
        - http2
  - eve-log:
      enabled: yes
      filetype: redis
      redis:             # same as above
        server: 127.0.0.1
        port: 6379
        mode: rpush
        key: suricata-h2
        async: true
      types:
        - alert:
            metadata: yes
            tagged-packets: no
```

Not both types in one eve-log: all capture threads share one connection and one lock
per eve-log, and at 5000 requests/s that stalled Suricata until it lost packets.
`pipelining` has no effect with `async: true`. With `async: false` it works and is
cheaper, but then a Valkey that hangs stops the capture; see Measured.

and load the rules (add the file if `rule-files` exists already):

```yaml
default-rule-path: /etc/suricata/rules
rule-files:
  - h2-body.rules
```

`stream.reassembly.depth` must be `0`, or long HTTP/2 connections stop being
recorded once they pass it. The third rule never matches but must stay: without a
`file.data` rule, Suricata 7.0 captures only the first piece of a body.

In `af-packet`, for the capture interface:

```yaml
    ring-size: 100000
    block-size: 1048576
    block-timeout: 100
```

This lets Suricata pause for 4 s without losing a packet, for 153 MB per capture
thread. With `ring-size: 16384` and the default `block-timeout` of 10 ms it is under
0.6 s; see Measured.

The sizes `{1,5120}` and `{1,1024}` in `h2-body.rules` set how much is captured, at
most about 32 KB.

## Settings

| Variable | Default | |
|---|---|---|
| `VALKEY_ADDR` | `127.0.0.1:6379` | |
| `VALKEY_PASSWORD` | | |
| `INPUT_KEY` | `suricata-h2` | list to read |
| `OUTPUT_KEY` | `suricata` | list to write |
| `H2C_HOLD_SECS` | `2` | how long a transaction waits for its bodies |
| `H2C_WORKERS` | `4` | a connection always stays on one worker |
| `H2C_BATCH` | `500` | records per read and write |
| `REDACT_SENSITIVE_HEADERS` | `true` | |
| `REDACT_PASSWORDS` | `true` | `password=...` and `"password":"..."` in URLs and bodies; no other names or formats |

## Operation

Once a minute it logs its totals. Watch:

- `waiting`: records in the input list. Alert on this list as on `suricata`.
- `write_retries`: Valkey is away or full. The shipper then holds about
  `H2C_HOLD_SECS` of traffic and leaves the rest in the input list. Suricata's own
  writes to a full Valkey are lost without a message.
- `unpaired`: alerts whose body could not be told for certain. The body is left out;
  a wrong one is never written. Expected only just after a start.
- `lost`, `bad`: should stay 0.

A normal stop delivers what is held; a few transactions around it may lack a body. A
crash loses the transactions of about the last `H2C_HOLD_SECS`.

## Syslog mode

`entrypoint.sh` of the sensor image starts it when `ENABLE_H2C_LOG=true`. It follows
`h2c-eve-*.json`, deletes each file once it has read it and Suricata has moved on to the
next, and sends one message per transaction. The environment variables are in the
[sensor's README](../README.md#environment-variables); also `H2C_EVE_GLOB` (the files) and
`H2C_PRINT=true` (messages to stdout, for tests).

Unlike the Valkey mode:

- While the syslog server is away, messages are dropped and counted in `lost`, as the Lua
  script does. Waiting would let the EVE files fill the disk.
- Passwords in URLs and bodies are not masked here; Logstash does that for this path.
- `waiting` is the number of EVE files, 1 when it keeps up.
- After a restart it reads the current file from the start, so up to a minute of
  transactions is sent twice.

## Limits

- Non-ASCII bytes arrive as `.`; Chinese text in raw UTF-8 cannot be recovered.
- A packet raises at most 15 alerts (`packet-alert-max`), so when more bodies than
  that complete in one packet, the oldest requests have no body.
- After a gap in the capture Suricata stops parsing that HTTP/2 connection.

## Tests

`docker build h2c-shipper` runs `go vet` and the tests. `testdata/eve-7.0.11.json` was
written by Suricata 7.0.11 from synthetic traffic.

Measured on 2026-12-29 on a laptop (8 cores, Valkey on the same machine, generated
records with a 2 KB request body on 20 % of the transactions), as fast as it could
work off a full list:

| connections | workers | transactions/s |
|---|---|---|
| 50 | 4 | about 76 000 |
| 5 | 4 | about 64 000 |
| 5 | 1 | about 40 000 |

### Live traffic

2026-12-29, Suricata 7.0.11 with 8 capture threads and `ring-size: 100000`, on a shared
72-CPU server (load average 40 to 50), captured from a Docker network interface. 80 %
GET, 20 % POST with a 2 KB body, 10 requests at a time per connection. Every request had
its own id, so each logged body was checked against its request. No body was ever
attached to the wrong request.

| requests/s | connections | eve-logs | runs | transactions lost | kernel drops |
|---|---|---|---|---|---|
| 1000 | 50 | one, async | 1 | 0 | 0 |
| 2500 | 50 | one, async | 1 | 0 | 0 |
| 5000 | 50 | one, async | 3 | 22 to 30 % | 20 901 to 49 930 |
| 5000 | 50 | **two, async** | 4 | **0** | **0** |
| 5000 | 50 | one, `async: false` | 3 | 0 | 0 |
| 5000 | 5 | two, async | 2 | 0, 23 % | 0, 24 585 |
| 5000 | 5 | one, `async: false` | 2 | 0, 43 % | 0, 19 506 |

- The losses are Suricata's: a dropped packet ends the parsing of that connection. The
  shipper delivered everything it received.
- At 5000/s the shipper used about 1.1 CPUs and 83 MB, Valkey 0.65 CPUs, and records left
  the shipper 2.1 s (median) to 3.2 s after the packet. The input list stayed under 1000.
- Over 5 connections several can land on one capture thread and fill it. Those runs used
  50 requests at a time.
- Valkey frozen for 5 s at 2500/s: with two async eve-logs 106 of 62 500 transactions were
  lost, 55 written twice, and 8 % had no response body (their alerts came after the hold). With
  `async: false` 57 % were lost, because every connection got a gap.

### Capture buffer

2026-12-30, same setup, two async eve-logs. A block is closed after `block-timeout` even
when it is nearly empty, so with the default 10 ms most of the ring stays unused. At
5000/s over 50 connections, with Suricata stopped on purpose for growing times:

| ring-size | block-timeout | memory per thread | no loss at | loss at |
|---|---|---|---|---|
| 16384 | 10 (default) | 26 MB | 0.35 s | 0.55 s |
| 16384 | 100 | 26 MB | 1.2 s | 2.2 s |
| 100000 | 10 (default) | 153 MB | 1.3 s | 2.2 s |
| 100000 | 100 | 153 MB | 4.2 s | - |

Without stopping it, 34 to 40 s at 5000/s:

| ring-size | block-timeout | capture threads | runs with loss |
|---|---|---|---|
| 16384 | 10 | 8 | 2 of 5 |
| 16384 | 10 | 16 | 2 of 6 |
| 16384 | 100 | 8 | 0 of 5 |
| 16384 | 100 | 16 | 0 of 3 |
| 100000 | 10 | 8 | 0 of 5 |
| 100000 | 100 | 16 | 0 of 5 |

2500/s with `ring-size: 16384` and the default timeout: no loss in 2 runs. `block-timeout:
100` adds up to 0.1 s of delay.

### 72 capture threads

2026-12-31, the same server, the setup above (`threads: auto`, `ring-size: 100000`,
`block-timeout: 100`, `depth: 0`, two eve-logs), the image's own entrypoint, Suricata limited
to 16 CPUs:

| requests/s | connections | runs | transactions lost | kernel drops |
|---|---|---|---|---|
| 1000 | 5 | 1 | 0 | 0 |
| 2500 | 5 | 2 | 0 | 0 |
| 2500 | 50 | 1 | 0 | 0 |
| 5000 | 5 | 2 | 0 | 0 |
| 5000 | 50 | 3 | 0 | 0 |

Every body was on its own request; 10 of 820 000 responses had none, because their packet
raised more than 15 alerts. Suricata took about 28 s to start and records nothing until
then. `docker stats` showed 5.8 GB, without the capture buffers: the host had about 15 GB
less available.

Not measured: a physical mirror port, a sensor's full `suricata.yaml`, Logstash at this rate.
