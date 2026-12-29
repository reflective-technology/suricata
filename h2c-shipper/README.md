# h2c-shipper

Adds request and response bodies to the cleartext HTTP/2 (h2c) transactions of a
sensor that ships EVE through Valkey. HTTP/1.1 is not touched.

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

**3. Suricata**: mount `h2-body.rules` as `/etc/suricata/rules/h2-body.rules`, then in
`suricata.yaml` change the list of the HTTP/2 eve-log and add the alerts:

```yaml
        key: suricata-h2
      types:
        - http2
        - alert:
            metadata: yes
            tagged-packets: no
```

and load the rules (add the file if `rule-files` exists already):

```yaml
default-rule-path: /etc/suricata/rules
rule-files:
  - h2-body.rules
```

`stream.reassembly.depth` must be `0`, or long HTTP/2 connections stop being
recorded once they pass it. The third rule never matches but must stay: without a
`file.data` rule, Suricata 7.0 captures only the first piece of a body.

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

Not measured: a sensor under live traffic.
