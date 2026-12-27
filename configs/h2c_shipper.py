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
"""
import glob
import json
import os
import socket
import sys
import time

REQ_SID = 9990101
RESP_SID = 9990102
CAPTURE_SIDS = {REQ_SID: "reqbody", RESP_SID: "respbody"}
STATE_TTL_SECS = 120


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


def header_value(headers, name):
    """First value of a header, case-insensitive (HTTP/2 names are lower case)."""
    name = name.lower()
    for h in headers or []:
        if str(h.get("name", "")).lower() == name:
            return str(h.get("value", ""))
    return ""


def regular_headers(headers):
    """Headers without the HTTP/2 pseudo-headers (:method, :path, ...)."""
    return [h for h in headers or [] if not str(h.get("name", "")).startswith(":")]


def headers_size(headers):
    # each header counted as "Name: Value\r\n", as http_custom.lua does
    return sum(len(str(h.get("name", ""))) + 2 + len(str(h.get("value", ""))) + 2
               for h in regular_headers(headers))


def raw_headers(headers):
    return "".join("%s: %s\r\n" % (h.get("name", ""), h.get("value", ""))
                   for h in regular_headers(headers)) + "\r\n"


def lua_time(ts):
    """EVE "2026-12-27T01:02:03.123456+0000" -> "2026-12-27T01:02:03Z" (as the Lua script)."""
    return ts[:19] + "Z" if len(ts) >= 19 else ""


def to_int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


class Joiner:
    """Pairs capture alerts with their stream and joins them with the http events."""

    def __init__(self, hold_secs=2.0, clock=time.monotonic):
        self.hold = hold_secs
        self.clock = clock
        self.groups = {}   # (flow_id, timestamp, sid) -> [alerts seen, last seen]
        self.bodies = {}   # (flow_id, stream_id) -> {"reqbody"/"respbody": value, "_t": seen}
        self.pending = []  # [(seen, http event)], in arrival order
        self.unpaired = 0  # alerts whose position had no value (should stay 0)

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
        g = self.groups.setdefault(key, [0, now])
        k = g[0]
        g[0] += 1
        g[1] = now
        values = [v[name] for v in e.get("metadata", {}).get("pktvars", []) if name in v]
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
            _, e = self.pending.pop(0)
            stream = to_int(e["http"]["http2"].get("stream_id"))
            b = self.bodies.pop((e.get("flow_id"), stream), {})
            out.append((e, b.get("reqbody"), b.get("respbody")))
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
        req_h = h.get("request_headers", [])
        resp_h = h.get("response_headers", [])
        url = str(h.get("url", ""))
        path, _, query = url.partition("?")
        ext = ""
        last = path.rsplit("/", 1)[-1]
        if "." in last:
            ext = last.rsplit(".", 1)[-1]

        def req(n):
            return header_value(req_h, n)

        def resp(n):
            return header_value(resp_h, n)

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
            req_ct_len, headers_size(req_h) + req_body_len, h.get("status", "") or resp(":status"),
            resp("content-type"), resp_ct_len,
            authorization, req("host") or req(":authority"), resp("etag"), resp("last-modified"),
            resp("server"),
            req("accept-language"), resp("location"), set_cookie, cookie,
            req("x-forwarded-host"), resp("x-powered-by"),
            headers_size(resp_h) + resp_body_len, 0,
            resp_body_len, req_body_len,
            req("x-client-ip"), req("x-real-ip"),
        )
        if self.raw_capture:
            msg += " request_header=%s response_header=%s request_body=%s response_body=%s" % (
                lua_json_string(raw_headers(req_h)), lua_json_string(raw_headers(resp_h)),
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
        data = self.f.read()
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


def main():
    body_max = env_int("HTTP_BODY_MAX_SIZE", 1024)
    fmt = Formatter(
        req_max=env_int("HTTP_REQUEST_BODY_MAX_SIZE", body_max),
        resp_max=env_int("HTTP_RESPONSE_BODY_MAX_SIZE", body_max),
        redact=env_bool("REDACT_SENSITIVE_HEADERS", True),
        raw_capture=env_bool("ENABLE_RAW_CAPTURE", False),
    )
    joiner = Joiner(hold_secs=float(os.getenv("H2C_HOLD_SECS", "2")))
    follower = Follower(os.getenv("H2C_EVE_GLOB", "/var/log/suricata/h2c-eve-*.json"))
    if env_bool("H2C_PRINT", False):
        def emit(m):
            print(m, flush=True)
    else:
        sender = SyslogSender(os.getenv("SYSLOG_HOST", "127.0.0.1"), os.getenv("SYSLOG_PORT", "514"),
                              env_int("TCP_MAX_RETRIES", 10), env_int("TCP_RETRY_DELAY", 10))

        def emit(m):
            sender.send(syslog_frame(m))
    while True:
        lines = follower.lines()
        for raw in lines:
            if not raw.strip():
                continue
            try:
                joiner.add(json.loads(raw))
            except ValueError:
                print("Warning: h2c shipper skipped a line that is not JSON", file=sys.stderr, flush=True)
        for e, req, resp in joiner.ready():
            emit(fmt.message(e, req, resp))
        if not lines:
            time.sleep(0.2)


if __name__ == "__main__":
    main()
