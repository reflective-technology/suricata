#!/usr/bin/env python3
"""Ship cleartext HTTP/2 (h2c) transactions to syslog in http_custom.lua's format.

http_custom.lua only sees HTTP/1 (on 7.x the Lua tx logger is HTTP/1 only), so
h2c transactions were never shipped. Suricata writes them to a separate EVE file
(see the h2c eve-log in suricata.yaml):

- event_type "http" with an "http2" object: one per HTTP/2 transaction;
- event_type "alert" of the body-capture rules that entrypoint.sh generates: the
  first bytes of the request / response body in metadata.pktvars.

This script follows those files, joins each transaction with its bodies on
(flow_id, stream_id) and sends one syslog message per transaction over TCP, like
the Lua script does for HTTP/1.

Pairing: pktvars belong to the packet, not to the alert. When the bodies of
several streams complete in one packet, every alert of that packet carries all
their values, in ascending stream order, while the alerts of one rule are written
in descending tx order. So alert k (0-based, in log order) of the group
(flow_id, timestamp, signature_id) owns value k counted from the end
(research/http2-pktvars on research/lua-8.0-port).

Environment (same names as http_custom.lua where they mean the same):
  SYSLOG_HOST, SYSLOG_PORT, TCP_MAX_RETRIES, TCP_RETRY_DELAY,
  HTTP_BODY_MAX_SIZE, REDACT_SENSITIVE_HEADERS, ENABLE_RAW_CAPTURE
  HTTP_REQUEST_BODY_MAX_SIZE / HTTP_RESPONSE_BODY_MAX_SIZE  per-direction limits,
                                default HTTP_BODY_MAX_SIZE
  H2C_EVE_GLOB      default /var/log/suricata/h2c-eve-*.json
  H2C_HOLD_SECS     how long a transaction waits for its body alerts, default 2
  H2C_PRINT         "true": print messages to stdout instead of syslog (tests)
  H2C_WORKERS       worker processes, default 2. The reader splits the EVE lines by
                    flow_id, so each connection's transactions and alerts stay in one
                    worker; one worker handles about 5000 transactions/s with bodies
"""
import collections
import glob
import json
import os
import re
import select
import signal
import socket
import sys
import time

REQ_SID = 9990101
RESP_SID = 9990102
CAPTURE_SIDS = {REQ_SID: "reqbody", RESP_SID: "respbody"}
STATE_TTL_SECS = 120
READ_CHUNK = 4 << 20   # bytes read from an EVE file (or a worker pipe) at a time
QUEUE_HIGH = 16 << 20  # the reader stops reading while a worker has this much queued


def env_bool(name, default):
    v = os.getenv(name)
    if v is None:
        return default
    v = v.lower()
    if v in ("false", "0", "no"):
        return False
    if v in ("true", "1", "yes"):
        return True
    return default


def env_int(name, default):
    try:
        return int(os.getenv(name, ""))
    except ValueError:
        return default


def lua_json_string(s):
    """json.encode of a Lua string, as lua-json writes it (also escapes "/")."""
    return json.dumps(s, ensure_ascii=True).replace("/", "\\/")


def scan_headers(headers, want_raw):
    """One pass over an EVE header list:
    - name (lower case) -> first value, pseudo-headers (:method, :authority, ...) included;
    - size of the regular headers, each counted as "Name: Value\r\n" as http_custom.lua does;
    - the regular headers as a raw header block (only when want_raw), else None."""
    m, size, raw = {}, 0, [] if want_raw else None
    for h in headers or ():
        name, value = str(h.get("name", "")), str(h.get("value", ""))
        lower = name.lower()
        if lower not in m:
            m[lower] = value
        if name[:1] == ":":
            continue
        size += len(name) + len(value) + 4
        if want_raw:
            raw.append("%s: %s\r\n" % (name, value))
    return m, size, ("".join(raw) + "\r\n") if want_raw else None


def lua_time(ts):
    """EVE "2026-12-27T01:02:03.123456+0000" -> "2026-12-27T01:02:03Z" (as the Lua script)."""
    return ts[:19] + "Z" if len(ts) >= 19 else ""


def to_int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


# Fast path for alert lines. An alert repeats the whole http object (every header), but
# only these fields are needed; decoding just them keeps the single-threaded shipper
# ahead of 5000 transactions per second. Inside JSON strings a quote is escaped, so
# '"name":' cannot match text inside a header or a body value.
_RE_SID = re.compile(rb'"signature_id":(\d+)')
_RE_FLOW = re.compile(rb'"flow_id":(\d+)')
_RE_TS = re.compile(rb'"timestamp":"([^"]*)"')
_RE_STREAM = re.compile(rb'"stream_id":(\d+)')
_DECODER = json.JSONDecoder()


def parse_line(raw):
    """An EVE line -> the event (alerts of the capture rules reduced to what Joiner uses),
    or None for lines the shipper does not need."""
    if b'"event_type":"alert"' in raw:
        m = _RE_SID.search(raw)
        if not m or int(m.group(1)) not in CAPTURE_SIDS:
            return None
        flow, ts, stream = _RE_FLOW.search(raw), _RE_TS.search(raw), _RE_STREAM.search(raw)
        # every alert of a packet repeats the same pktvars (with few busy connections, often
        # many bodies): left undecoded here, Joiner decodes them once per packet
        i = raw.find(b'"pktvars":')
        return {"event_type": "alert", "flow_id": int(flow.group(1)) if flow else None,
                "timestamp": ts.group(1).decode() if ts else None,
                "alert": {"signature_id": int(m.group(1))},
                "http": {"http2": {"stream_id": int(stream.group(1)) if stream else None}},
                "pktvars_raw": raw[i + 10:] if i >= 0 else b"[]"}
    if b'"event_type":"http"' in raw:
        return json.loads(raw)
    return None


class Joiner:
    """Pairs capture alerts with their stream and joins them with the http events."""

    def __init__(self, hold_secs=2.0, clock=time.monotonic):
        self.hold = hold_secs
        self.clock = clock
        self.groups = {}   # (flow_id, timestamp, sid) -> [alerts seen, last seen]
        self.bodies = {}   # (flow_id, stream_id) -> {"reqbody"/"respbody": value, "_t": seen}
        self.pending = collections.deque()  # (seen, http event), in arrival order
        self.unpaired = 0  # alerts whose position had no value (should stay 0)
        self.next_cleanup = 0.0

    def add(self, event):
        t = event.get("event_type")
        if t == "alert":
            self._alert(event)
        elif t == "http" and isinstance(event.get("http", {}).get("http2"), dict):
            # stream 0 carries the connection's SETTINGS / GOAWAY, not a request
            if to_int(event["http"]["http2"].get("stream_id")) == 0:
                return
            self.pending.append((self.clock(), event))

    def _alert(self, e):
        sid = e.get("alert", {}).get("signature_id")
        name = CAPTURE_SIDS.get(sid)
        if name is None:
            return
        now = self.clock()
        key = (e.get("flow_id"), e.get("timestamp"), sid)
        g = self.groups.get(key)
        if g is None:   # first alert of this packet and rule: its values serve the whole group
            if "pktvars_raw" in e:
                pktvars = _DECODER.raw_decode(e["pktvars_raw"].decode("utf-8", "replace"))[0]
            else:
                pktvars = e.get("metadata", {}).get("pktvars", [])
            g = self.groups[key] = [0, now, [v[name] for v in pktvars if name in v]]
        k = g[0]
        g[0] += 1
        g[1] = now
        values = g[2]
        if k >= len(values):
            self.unpaired += 1
            return
        stream = to_int(e.get("http", {}).get("http2", {}).get("stream_id"))
        b = self.bodies.setdefault((e.get("flow_id"), stream), {})
        b[name] = values[len(values) - 1 - k]
        b["_t"] = now

    def ready(self, flush=False):
        """Transactions whose hold time is over, with their bodies."""
        now = self.clock()
        out = []
        while self.pending and (flush or now - self.pending[0][0] >= self.hold):
            _, e = self.pending.popleft()
            stream = to_int(e["http"]["http2"].get("stream_id"))
            b = self.bodies.pop((e.get("flow_id"), stream), {})
            out.append((e, b.get("reqbody"), b.get("respbody")))
        if now >= self.next_cleanup:   # bodies never claimed, finished alert groups
            self.next_cleanup = now + 5
            for key in [key for key, v in self.bodies.items() if now - v["_t"] > STATE_TTL_SECS]:
                del self.bodies[key]
            for key in [key for key, v in self.groups.items() if now - v[1] > STATE_TTL_SECS]:
                del self.groups[key]
        return out


class Formatter:
    def __init__(self, req_max=1024, resp_max=1024, redact=True, raw_capture=False):
        self.req_max = req_max
        self.resp_max = resp_max
        self.redact = redact
        self.raw_capture = raw_capture

    def message(self, e, reqbody, respbody):
        h = e.get("http", {})
        req_m, req_hsize, req_raw = scan_headers(h.get("request_headers"), self.raw_capture)
        resp_m, resp_hsize, resp_raw = scan_headers(h.get("response_headers"), self.raw_capture)
        url = str(h.get("url", ""))
        path, _, query = url.partition("?")
        ext = ""
        last = path.rsplit("/", 1)[-1]
        if "." in last:
            ext = last.rsplit(".", 1)[-1]

        def req(n):
            return req_m.get(n, "")

        def resp(n):
            return resp_m.get(n, "")

        authorization, cookie, set_cookie = req("authorization"), req("cookie"), resp("set-cookie")
        if self.redact:
            authorization = "[REDACTED]" if authorization else ""
            cookie = "[REDACTED]" if cookie else ""
            set_cookie = "[REDACTED]" if set_cookie else ""

        req_ct_len = req("content-length")
        resp_ct_len = resp("content-length")
        # body sizes: the Content-Length header when there is one; otherwise what is known:
        # the response length Suricata logged, the captured prefix of the request body
        req_body_len = to_int(req_ct_len)
        if req_body_len is None:
            req_body_len = len(reqbody or "")
        resp_body_len = to_int(resp_ct_len)
        if resp_body_len is None:
            resp_body_len = to_int(h.get("length")) or 0

        msg = (
            'time="%s" src="%s" dest="%s" src_port=%s dest_port=%s '
            'http_method="%s" version="%s" uri_path="%s" '
            'uri_query="%s" file_extension="%s" url_domain="%s" '
            'request_connection="%s" http_user_agent="%s" http_accept="%s" '
            'http_referrer="%s" x_forwarded_for="%s" request_content_type="%s" '
            'request_content_length="%s" bytes_in=%d status="%s" '
            'response_content_type="%s" response_content_length="%s" '
            'authorization="%s" host="%s" etag="%s" last_modified="%s" server="%s" '
            'http_accept_language="%s" location="%s" set_cookie="%s" cookie="%s" '
            'x_forwarded_host="%s" x_powered_by="%s" '
            'bytes_out="%s" duration=%d '
            'body_bytes_out="%s" body_bytes_in="%s" '
            'x_client_ip="%s" x_real_ip="%s"'
        ) % (
            lua_time(str(e.get("timestamp", ""))), e.get("src_ip", ""), e.get("dest_ip", ""),
            e.get("src_port", ""), e.get("dest_port", ""),
            h.get("http_method", "") or req(":method"), "HTTP/2", path,
            query, ext, h.get("hostname", "") or req(":authority"),
            req("connection"), req("user-agent"), req("accept"),
            req("referer"), req("x-forwarded-for"), req("content-type"),
            req_ct_len, req_hsize + req_body_len, h.get("status", "") or resp(":status"),
            resp("content-type"), resp_ct_len,
            authorization, req("host") or req(":authority"), resp("etag"), resp("last-modified"),
            resp("server"),
            req("accept-language"), resp("location"), set_cookie, cookie,
            req("x-forwarded-host"), resp("x-powered-by"),
            resp_hsize + resp_body_len, 0,
            resp_body_len, req_body_len,
            req("x-client-ip"), req("x-real-ip"),
        )
        if self.raw_capture:
            msg += " request_header=%s response_header=%s request_body=%s response_body=%s" % (
                lua_json_string(req_raw), lua_json_string(resp_raw),
                lua_json_string((reqbody or "")[:self.req_max]),
                lua_json_string((respbody or "")[:self.resp_max]))
        return msg


def syslog_frame(message):
    # same envelope as http_custom.lua: <13>, local time, host "suricata", app "pcap"
    return "<13>%s suricata pcap: %s\n" % (time.strftime("%b %d %H:%M:%S"), message)


class SyslogSender:
    def __init__(self, host, port, max_retries=10, retry_delay=10):
        self.addr = (host, int(port))
        self.max_retries = max_retries
        self.retry_delay = retry_delay
        self.sock = None
        self.next_try = 0.0
        self.dropped = 0
        self._connect(initial=True)

    def _connect(self, initial=False):
        tries = self.max_retries + 1 if initial else 1
        for i in range(tries):
            try:
                self.sock = socket.create_connection(self.addr, timeout=10)
                print("Info: h2c shipper connected to syslog server %s:%s" % self.addr, flush=True)
                return True
            except OSError as err:
                print("Error: h2c shipper failed to connect to syslog server: %s" % err, flush=True)
                if i + 1 < tries:
                    time.sleep(self.retry_delay)
        self.sock = None
        self.next_try = time.monotonic() + self.retry_delay
        return False

    def send(self, line):
        if self.sock is None and (time.monotonic() < self.next_try or not self._connect()):
            # like the Lua script: while the syslog server is away, messages are dropped
            self.dropped += 1
            return
        try:
            self.sock.sendall(line.encode("utf-8", "replace"))
        except OSError:
            self.sock = None
            if self._connect():
                try:
                    self.sock.sendall(line.encode("utf-8", "replace"))
                    return
                except OSError:
                    self.sock = None
            self.dropped += 1


class Follower:
    """Reads the rotated EVE files in order and deletes each one once a newer one exists
    and it has been read to the end."""

    def __init__(self, pattern):
        self.pattern = pattern
        self.path = None
        self.f = None
        self.partial = b""

    def lines(self):
        files = sorted(glob.glob(self.pattern))
        if self.f is None:
            if not files:
                return []
            self.path = files[0]
            self.f = open(self.path, "rb")
        data = self.f.read(READ_CHUNK)
        if data:
            *complete, self.partial = (self.partial + data).split(b"\n")
            return complete
        if not any(p > self.path for p in files):
            return []
        # at the end and Suricata has moved on to a newer file: done with this one
        # (a last line without its newline is taken as it is)
        out = [self.partial] if self.partial else []
        self.partial = b""
        self.f.close()
        self.f = None
        try:
            os.remove(self.path)
        except OSError:
            pass
        return out


def shard_of(raw, workers):
    """Worker for an EVE line: by flow_id, so a transaction and its alerts meet in one
    worker. None for lines no worker needs."""
    if b'"event_type":"alert"' not in raw and b'"event_type":"http"' not in raw:
        return None
    m = _RE_FLOW.search(raw)
    return int(m.group(1)) % workers if m else None


class Pipeline:
    """Parse, pair, format and send: one per worker (or the whole shipper with one)."""

    def __init__(self):
        body_max = env_int("HTTP_BODY_MAX_SIZE", 1024)
        self.fmt = Formatter(
            req_max=env_int("HTTP_REQUEST_BODY_MAX_SIZE", body_max),
            resp_max=env_int("HTTP_RESPONSE_BODY_MAX_SIZE", body_max),
            redact=env_bool("REDACT_SENSITIVE_HEADERS", True),
            raw_capture=env_bool("ENABLE_RAW_CAPTURE", False),
        )
        self.joiner = Joiner(hold_secs=float(os.getenv("H2C_HOLD_SECS", "2")))
        self.print_only = env_bool("H2C_PRINT", False)
        self.sender = None if self.print_only else SyslogSender(
            os.getenv("SYSLOG_HOST", "127.0.0.1"), os.getenv("SYSLOG_PORT", "514"),
            env_int("TCP_MAX_RETRIES", 10), env_int("TCP_RETRY_DELAY", 10))

    def feed(self, lines):
        for raw in lines:
            if not raw.strip():
                continue
            try:
                e = parse_line(raw)
                if e is not None:
                    self.joiner.add(e)
            except (ValueError, AttributeError):
                print("Warning: h2c shipper skipped a line that is not JSON", file=sys.stderr, flush=True)

    def flush(self, final=False):
        messages = [self.fmt.message(e, req, resp) for e, req, resp in self.joiner.ready(flush=final)]
        if not messages:
            return
        if self.print_only:
            for m in messages:
                print(m, flush=True)
        else:  # one write per batch; a lost batch counts once in sender.dropped
            self.sender.send("".join(syslog_frame(m) for m in messages))


def run_worker(fd):
    """Reads EVE lines from the reader's pipe until it closes."""
    pipeline, partial, eof = Pipeline(), b"", False
    while not eof:
        ready, _, _ = select.select([fd], [], [], 0.2)
        if ready:
            data = os.read(fd, READ_CHUNK)
            if data:
                *complete, partial = (partial + data).split(b"\n")
                pipeline.feed(complete)
            else:
                eof = True
        pipeline.flush(final=eof)


def main():
    follower = Follower(os.getenv("H2C_EVE_GLOB", "/var/log/suricata/h2c-eve-*.json"))
    workers = max(1, env_int("H2C_WORKERS", 2))
    if workers == 1:
        pipeline = Pipeline()
        while True:
            lines = follower.lines()
            pipeline.feed(lines)
            pipeline.flush()
            if not lines:
                time.sleep(0.2)
    # one reader (this process) and WORKERS forked workers, each with its own pipe and
    # syslog connection. A worker that dies breaks the reader's write and ends the
    # shipper; entrypoint.sh starts it again. When the reader ends, the workers see
    # their pipe close, send what they hold and exit.
    pipes = []
    for _ in range(workers):
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(w)
            for other in pipes:
                os.close(other)
            try:
                run_worker(r)
            finally:
                os._exit(0)
        os.close(r)
        pipes.append(w)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    # Non-blocking writes with a queue per worker: a worker that is behind must not keep
    # the others waiting. The files are read on only while every queue is short.
    outs = [OutQueue(w) for w in pipes]
    while True:
        lines = []
        if all(len(q) < QUEUE_HIGH for q in outs):
            lines = follower.lines()
            batches = [[] for _ in range(workers)]
            for raw in lines:
                k = shard_of(raw, workers)
                if k is not None:
                    batches[k].append(raw)
            for q, batch in zip(outs, batches):
                if batch:
                    q.put(b"\n".join(batch) + b"\n")
        busy = [q for q in outs if len(q)]
        if busy:
            _, writable, _ = select.select([], [q.fd for q in busy], [], 0.2)
            for q in busy:
                if q.fd in writable:
                    q.write()
        elif not lines:
            time.sleep(0.2)


class OutQueue:
    """Bytes waiting for one worker's pipe (non-blocking write end)."""

    def __init__(self, fd):
        self.fd = fd
        os.set_blocking(fd, False)
        self.chunks = collections.deque()
        self.offset = 0      # bytes of chunks[0] already written
        self.size = 0

    def __len__(self):
        return self.size

    def put(self, data):
        self.chunks.append(data)
        self.size += len(data)

    def write(self):
        while self.chunks:
            view = memoryview(self.chunks[0])[self.offset:]
            try:
                n = os.write(self.fd, view)
            except BlockingIOError:
                return
            self.size -= n
            if n < len(view):
                self.offset += n
                return
            self.chunks.popleft()
            self.offset = 0

if __name__ == "__main__":
    main()
