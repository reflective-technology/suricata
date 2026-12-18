# HTTP/2 response bodies on Suricata 7.0.15: file-store and detection

Question: CyberEyes' raw-body mode (the Lua output) only covers HTTP/1.1, because
the 7.x Lua `HttpGet*` functions read libhtp transactions only. Can Suricata
7.0.15 hand over HTTP/2 (cleartext, h2c) response bodies through file-store v2,
and can rules match on them (`file.data`, `http.response_body`)?

## Findings (2026-12-15)

Image `public.ecr.aws/zuin/cybereyes/suricata:7.0.15` (build has
`HTTP2_DECOMPRESSION`), single thread, `h2c.pcap` from `make_h2c_pcap.py`:

| case | Content-Encoding | 7.0.15 | 8.0.7 |
|---|---|---|---|
| 200 KB body, 13 DATA frames | - | complete | complete |
| 3 MB body | - | complete | complete |
| two streams, DATA frames interleaved | - | both complete | both complete |
| `Upgrade: h2c` from HTTP/1.1 | - | complete | complete |
| 80 KB text | gzip | complete, stored decompressed | same |
| 80 KB text | br | complete, stored decompressed | same |
| 80 KB / 1 MB text | deflate, raw DEFLATE data | **last 10 KB / 14 KB missing**, file still `CLOSED` | complete |
| 80 KB text | deflate, zlib format (RFC 9110) | **no file at all**, `failed_decompression` anomaly | same |

- **file-store v2 gets HTTP/2 response bodies on 7.0.15.** Plain, gzip and br
  bodies are stored whole, byte for byte, with `fileinfo.state=CLOSED`; compressed
  bodies are stored decompressed. A 3 MB body and interleaved streams are fine.
- **`Content-Encoding: deflate` is the gap.** zlib-format deflate fails to
  decompress and nothing is stored, on 7.0.15 and 8.0.7 alike. Raw-deflate data
  is stored without its tail on 7.0.15, and the file is still marked `CLOSED`, so
  nothing in the event shows it is short; 8.0.7 stores it whole. Servers rarely
  send deflate (nginx and Apache send gzip or br), so how much production traffic
  this hits needs a look at the real `content-encoding` values.
- **Correlating a stored body with its request**: see "Pairing a stored body
  with its request" below. The file is `filestore/<sha256[0:2]>/<sha256>`;
  `fileinfo.filename` is empty for HTTP/2.
- **7.0.15 leaves `http.hostname` empty for HTTP/2** (the `:authority` header is
  only in `request_headers`); 8.0.7 fills it in.
- 7.0.15 also raises `invalid_http1_settings` on an `HTTP2-Settings` value that
  uses the base64url characters `-` / `_`; the upgrade still works.

## Pairing a stored body with its request (2026-12-16)

`pair.py`, used by `compare.py` and `live.sh`, pairs each `fileinfo` event with
the `http` event of the same transaction; the URL and stream id of the paired
`http` event then say which body it is (no more matching on the URL alone,
which repeats in real traffic).

| key | HTTP/1 | HTTP/2 |
|---|---|---|
| `fileinfo` event | `flow_id` + `fileinfo.tx_id` | `flow_id` + `http.http2.stream_id` |
| `http` event | `flow_id` + top-level `tx_id` | `flow_id` + `http.http2.stream_id` |

- **`flow_id` + `tx_id` does not work for HTTP/2**:
  - 8.0.7 writes HTTP/2 `http` events **without a top-level `tx_id`** (7.0.15
    has it). Pairing on `tx_id` alone found 0 of 9 on 8.0.7.
  - After an HTTP/1.1 `Upgrade: h2c`, HTTP/2 transactions are numbered from 0
    again on the same flow: the `101` response and the first HTTP/2 response
    are both `tx_id 0`.
  - The `fileinfo` event has `tx_id` only as `fileinfo.tx_id`, not at the top level.
- `flow_id` + `stream_id` pairs every HTTP/2 body on both versions (stream ids
  are not reused within a connection). Where the `http` event has a `tx_id`
  (7.0.15), it equals `fileinfo.tx_id` for every pair.
- Result: pcap 9 of 9 and live 5 of 5 (4 HTTP/2 + 1 HTTP/1.1) paired, on 7.0.15
  and 8.0.7.

### Why HTTP/2 tx_ids in EVE have gaps (7.0.15)

A flow's HTTP/2 `tx_id`s in EVE skip numbers (a single request from curl to
nginx gives 0, 2, 3, 5). Nothing is lost. From the 7.0.15 source
(`rust/src/http2/http2.rs` `find_or_create_tx`, `parse_frames`;
`rust/src/http2/logger.rs` `log_http2`):

1. Each stream (request and response) is one transaction.
2. Each frame on stream 0 (SETTINGS, WINDOW_UPDATE, PING, GOAWAY) gets a
   transaction of its own, and so a tx_id.
3. A SETTINGS frame of length 0 is skipped and gets no transaction; every
   SETTINGS ACK is one.
4. A transaction is written to EVE only if it has headers, SETTINGS
   parameters, an error code (GOAWAY, RST_STREAM) or PRIORITY. WINDOW_UPDATE
   and PING transactions are never written: those are the gaps.

The `/big.bin` flow of `live.sh`:

| tx_id | frame | in EVE |
|---|---|---|
| 0 | curl SETTINGS, with parameters | `http`, `http2.request.settings` |
| 1 | curl WINDOW_UPDATE | no |
| 2 | stream 1: `GET /big.bin` and its response | `http`, `alert`; `fileinfo` as `fileinfo.tx_id` |
| 3 | nginx SETTINGS, with parameters | `http`, `http2.response.settings` |
| 4 | nginx WINDOW_UPDATE | no |
| 5 | curl GOAWAY when it closes | `http`, `http2.request.error_code: NOERROR` |

The pcap confirms rows 0 to 2: its client sends SETTINGS, WINDOW_UPDATE,
SETTINGS ACK, HEADERS and EVE has tx 0 and 2. For the live flow no pcap was
kept, so the WINDOW_UPDATEs at 1 and 4 are read from the gaps and the frames
curl and nginx send when a connection opens. 8.0.7 is not checked here.

Where the gaps fall depends on which control frames the client and the server
send, so an HTTP/2 tx_id says nothing about the stream; another reason to pair
HTTP/2 on `stream_id`.

To list the keys of every event (the fileinfo event has its tx_id only as
`fileinfo.tx_id`, the stream id is `http.http2.stream_id`):

```bash
jq -c '{flow_id, event_type, tx_id: (.tx_id // .fileinfo.tx_id), stream_id: .http.http2.stream_id}' results-live/suricata/eve.json
```

## Detection (2026-12-15)

Every decoded body carries a marker at its head, middle and tail
(`MK-<case>-<stream>-HEAD` etc.); `detect.rules` (generated with the pcap) has a
`content` rule for each marker with `file.data` and with `http.response_body`,
each under both the `http` and the `http2` rule header (120 rules). Run with
file-store on and with `DETECT_ONLY=1` (no file-store output, no `files` EVE
output, no `filestore` rule): the results are the same.

| case | 7.0.15 | 8.0.7 |
|---|---|---|
| plain 200 KB / 3 MB, interleaved, upgrade, gzip, br | head, middle, tail | head, middle, tail |
| deflate, raw DEFLATE data (80 KB / 1 MB) | head, middle; **tail missed** | head, middle, tail |
| deflate, zlib format | **nothing** | **nothing** |

- **Rules see HTTP/2 response bodies on 7.0.15 without file-store.** All 120 rules
  load; `file.data` and `http.response_body` behave the same, and so do `alert
  http` and `alert http2`. Compressed bodies are matched after decompression.
- A marker in the last bytes of a 3 MB body matches: with
  `stream.reassembly.depth: 0` no inspection limit cut in.
- Detection has exactly the file-store gaps: the content detection never sees is
  the content file-store does not store, so the deflate caveats above apply to
  rules as well.

## Live check with curl (2026-12-15)

`live.sh`: nginx (`nginx:alpine`, `listen 8080; http2 on;`, gzip for text and
JSON) serves h2c; Suricata 7.0.15 shares nginx's network namespace and captures
`eth0` live (`--pcap=eth0 -k none`) with `filestore.yaml`; curl
(`curlimages/curl`) sends the requests. 2524 packets, 0 dropped.

| curl | curl saw | EVE `http` | stored body |
|---|---|---|---|
| `--http2-prior-knowledge` 3 MB binary | HTTP/2 | `version: "2"`, stream 1 | 3 000 000 bytes, equal to the file |
| `--http2-prior-knowledge --compressed` 200 KB text | HTTP/2, 35 280 bytes gzip | `version: "2"`, `content-encoding: gzip` | 200 000 bytes, decompressed, equal |
| `--http2-prior-knowledge`, two URLs | HTTP/2, one connection | `version: "2"`, streams 1 and 3 | both equal |
| `--http2` (`Upgrade: h2c`) | **HTTP/1.1**: nginx ignores the upgrade | `version: HTTP/1.1` | not stored (the rule marks HTTP/2 only) |

- Live traffic from curl gives the same result as the pcap: Suricata 7.0.15 logs
  the HTTP/2 transactions and stores their bodies whole.
- To make curl speak HTTP/2 over `http://`, use `--http2-prior-knowledge`;
  `--http2` asks for an upgrade that nginx does not do, so the request stays
  HTTP/1.1.
- `http.hostname` is empty for the HTTP/2 events, as in the pcap run.

Not covered: TLS-decrypted traffic from Gigamon (whether its output still starts
with the HTTP/2 connection preface), captures that start mid-connection (HPACK
state is lost), request bodies, CPU and disk cost of storing every body, and
production traffic.

## Pitfalls found while building the pcap

Real stacks do these; a hand-made pcap must too, or Suricata drops data and the
result looks like a Suricata bug:

- TCP: the receiver must ACK within its window. Sending past 65535 bytes without
  an ACK gives `stream.est_packet_out_of_window` and the file ends `TRUNCATED`.
- HTTP/2: the client raises the flow-control window (`SETTINGS_INITIAL_WINDOW_SIZE`
  and a connection `WINDOW_UPDATE`), as browsers do.

## Running

Needs Docker, python3, scapy and brotli.

```bash
./run.sh                                                                     # 7.0.15
OUT=$PWD/results-8.0.7 IMAGE=public.ecr.aws/zuin/cybereyes/suricata:8.0.7-rc8 ./run.sh
DETECT_ONLY=1 OUT=$PWD/results-detect ./run.sh                               # without file-store
./live.sh                                   # live: nginx h2c + curl, pulls nginx:alpine and curlimages/curl
```

`filestore.yaml` stores what `filestore.rules` marks (every HTTP/2 response,
`flow:to_client; filestore;`) plus the generated `detect.rules`; `compare.py`
checks each expected stream against the stored file, then prints which markers
each rule keyword matched. It exits non-zero when a stored body differs, which
it does today because of the deflate cases (in `DETECT_ONLY` mode it only
reports).
