#!/usr/bin/env python3
"""Synthetic cleartext HTTP/2 (h2c) sessions for the file-store check.

Each case is its own TCP connection. Frames and HPACK are built by hand
(literal header fields, no Huffman, no dynamic table), so no h2 library
is needed. The expected response body of every stream, as the server sent
it on the wire and decoded, is written next to the pcap with its sha256.

usage: make_h2c_pcap.py OUT_DIR
  writes OUT_DIR/h2c.pcap and OUT_DIR/expected.tsv
"""
import gzip
import hashlib
import os
import random
import struct
import sys
import zlib

import brotli
from scapy.all import IP, TCP, Ether, wrpcap

CLIENT, SERVER = "10.2.0.10", "10.2.0.20"
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
MAX_FRAME = 16384
MSS = 1460

DATA, HEADERS, SETTINGS, WINDOW_UPDATE = 0x0, 0x1, 0x4, 0x8
END_STREAM, END_HEADERS, ACK = 0x1, 0x4, 0x1


def frame(ftype, flags, stream, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([ftype, flags]) + struct.pack(">I", stream) + payload


def hpack_int(value, prefix_bits, first_byte=0):
    limit = (1 << prefix_bits) - 1
    if value < limit:
        return bytes([first_byte | value])
    out = [first_byte | limit]
    value -= limit
    while value >= 128:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def hpack(headers):
    # literal header field without indexing, new name, no Huffman
    out = b""
    for name, value in headers:
        n, v = name.encode(), value.encode()
        out += b"\x00" + hpack_int(len(n), 7) + n + hpack_int(len(v), 7) + v
    return out


def request(stream, path):
    block = hpack([(":method", "GET"), (":scheme", "http"), (":authority", "h2.example"),
                   (":path", path), ("user-agent", "h2c-test"), ("accept-encoding", "gzip, deflate, br")])
    return frame(HEADERS, END_HEADERS | END_STREAM, stream, block)


def response_headers(stream, wire_body, encoding=None, ctype="application/octet-stream"):
    hdrs = [(":status", "200"), ("content-type", ctype), ("content-length", str(len(wire_body)))]
    if encoding:
        hdrs.append(("content-encoding", encoding))
    return frame(HEADERS, END_HEADERS, stream, hpack(hdrs))


def data_frames(stream, wire_body):
    frames = []
    for off in range(0, len(wire_body), MAX_FRAME):
        chunk = wire_body[off:off + MAX_FRAME]
        last = off + MAX_FRAME >= len(wire_body)
        frames.append(frame(DATA, END_STREAM if last else 0, stream, chunk))
    return frames


def blob(seed, size):
    rnd = random.Random(seed)
    return bytes(rnd.getrandbits(8) for _ in range(size))


def text(seed, size):
    rnd = random.Random(seed)
    words = [b"alpha", b"bravo", b"charlie", b"delta", b"echo", b"<div>", b"</div>", b"\n", b"{\"id\":"]
    out = b""
    while len(out) < size:
        out += rnd.choice(words) + b" "
    return out[:size]


SERVER_SETTINGS = frame(SETTINGS, 0, 0) + frame(SETTINGS, ACK, 0)
# Like a browser: a large per-stream window (SETTINGS_INITIAL_WINDOW_SIZE) and a
# connection WINDOW_UPDATE, so the server may send past the 65535-byte default.
BIG_WINDOW = 0x7FFFFFFF
CLIENT_START = (PREFACE + frame(SETTINGS, 0, 0, struct.pack(">HI", 0x4, BIG_WINDOW))
                + frame(WINDOW_UPDATE, 0, 0, struct.pack(">I", BIG_WINDOW - 65535)))

POSITIONS = ("HEAD", "MID", "TAIL")


def marker(name, stream, pos):
    return ("MK-%s-%d-%s" % (name, stream, pos)).encode()


def mark(name, stream, body):
    """Overwrite the start, middle and end of the decoded body with markers
    that detection rules look for."""
    body = bytearray(body)
    for pos in POSITIONS:
        m = marker(name, stream, pos)
        at = {"HEAD": 0, "MID": len(body) // 2, "TAIL": len(body) - len(m)}[pos]
        body[at:at + len(m)] = m
    return bytes(body)


# Each case: name, list of (direction, bytes) exchanges, list of expected streams
# expected: (case, stream, path, encoding, wire_body, decoded_body)
expected = []
cases = []


def simple_case(name, path, decoded, encoding=None, ctype="application/octet-stream"):
    decoded = mark(name, 1, decoded)
    if encoding == "gzip":
        wire = gzip.compress(decoded, mtime=0)
    elif encoding == "deflate":
        # RFC 9110: "deflate" is the zlib format
        wire = zlib.compress(decoded)
    elif encoding == "deflate-raw":
        # raw DEFLATE without the zlib header, which some servers send as "deflate"
        c = zlib.compressobj(wbits=-15)
        wire = c.compress(decoded) + c.flush()
    elif encoding == "br":
        wire = brotli.compress(decoded)
    else:
        wire = decoded
    server = SERVER_SETTINGS + response_headers(1, wire, header_encoding(encoding), ctype) + b"".join(data_frames(1, wire))
    cases.append((name, [("c", CLIENT_START + frame(SETTINGS, ACK, 0) + request(1, path)), ("s", server)]))
    expected.append((name, 1, path, encoding or "-", wire, decoded))


def header_encoding(encoding):
    return "deflate" if encoding == "deflate-raw" else encoding


# 1. prior knowledge, 200 KB binary body over 13 DATA frames
simple_case("plain_200k", "/files/plain.bin", blob(1, 200_000))
# 2. 3 MB binary body
simple_case("plain_3m", "/files/big.bin", blob(2, 3_000_000))
# 3-5. compressed text bodies
simple_case("gzip_80k", "/page.html", text(3, 80_000), "gzip", "text/html")
simple_case("deflate_80k", "/api.json", text(4, 80_000), "deflate", "application/json")
simple_case("deflate_raw_80k", "/api2.json", text(9, 80_000), "deflate-raw", "application/json")
simple_case("deflate_raw_1m", "/api3.json", text(10, 1_000_000), "deflate-raw", "application/json")
simple_case("br_80k", "/app.js", text(5, 80_000), "br", "application/javascript")

# 6. two streams on one connection, DATA frames interleaved
b1, b3 = mark("interleaved", 1, blob(6, 70_000)), mark("interleaved", 3, text(7, 50_000))
f1, f3 = data_frames(1, b1), data_frames(3, b3)
inter = []
for i in range(max(len(f1), len(f3))):
    if i < len(f1):
        inter.append(f1[i])
    if i < len(f3):
        inter.append(f3[i])
server = (SERVER_SETTINGS + response_headers(1, b1) + response_headers(3, b3, ctype="text/plain")
          + b"".join(inter))
cases.append(("interleaved", [("c", CLIENT_START + frame(SETTINGS, ACK, 0) + request(1, "/one") + request(3, "/three")),
                              ("s", server)]))
expected.append(("interleaved", 1, "/one", "-", b1, b1))
expected.append(("interleaved", 3, "/three", "-", b3, b3))

# 7. HTTP/1.1 Upgrade: h2c; the response to the upgraded request is stream 1
b_up = mark("upgrade", 1, blob(8, 60_000))
upgrade_req = (b"GET /upgraded.bin HTTP/1.1\r\nHost: h2.example\r\nConnection: Upgrade, HTTP2-Settings\r\n"
               b"Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\nUser-Agent: h2c-test\r\n\r\n")
switching = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"
cases.append(("upgrade", [("c", upgrade_req),
                          ("s", switching + SERVER_SETTINGS + response_headers(1, b_up) + b"".join(data_frames(1, b_up))),
                          ("c", CLIENT_START + frame(SETTINGS, ACK, 0))]))
expected.append(("upgrade", 1, "/upgraded.bin", "-", b_up, b_up))


def session(sport, exchanges, t0):
    pkts = []
    t = [t0]
    seq = {"c": 1000, "s": 5000}

    def add(src, dst, sp, dp, flags, s, a, payload=b""):
        p = Ether() / IP(src=src, dst=dst) / TCP(sport=sp, dport=dp, flags=flags, seq=s, ack=a, window=65535) / payload
        p.time = t[0]
        t[0] += 0.0005
        pkts.append(p)

    add(CLIENT, SERVER, sport, 80, "S", seq["c"], 0); seq["c"] += 1
    add(SERVER, CLIENT, 80, sport, "SA", seq["s"], seq["c"]); seq["s"] += 1
    add(CLIENT, SERVER, sport, 80, "A", seq["c"], seq["s"])
    for direction, payload in exchanges:
        for off in range(0, len(payload), MSS):
            seg = payload[off:off + MSS]
            if direction == "c":
                add(CLIENT, SERVER, sport, 80, "PA", seq["c"], seq["s"], seg)
            else:
                add(SERVER, CLIENT, 80, sport, "PA", seq["s"], seq["c"], seg)
            seq[direction] += len(seg)
            # ACK every segment so the sender never runs past the 65535-byte TCP window
            if direction == "c":
                add(SERVER, CLIENT, 80, sport, "A", seq["s"], seq["c"])
            else:
                add(CLIENT, SERVER, sport, 80, "A", seq["c"], seq["s"])
    add(CLIENT, SERVER, sport, 80, "FA", seq["c"], seq["s"]); seq["c"] += 1
    add(SERVER, CLIENT, 80, sport, "FA", seq["s"], seq["c"]); seq["s"] += 1
    add(CLIENT, SERVER, sport, 80, "A", seq["c"], seq["s"])
    return pkts


out_dir = sys.argv[1]
os.makedirs(out_dir, exist_ok=True)
pkts = []
for i, (name, exchanges) in enumerate(cases):
    pkts += session(41000 + i, exchanges, 1767225600 + i)
wrpcap(os.path.join(out_dir, "h2c.pcap"), pkts)

with open(os.path.join(out_dir, "expected.tsv"), "w") as f:
    f.write("case\tstream\tpath\tencoding\twire_size\twire_sha256\tdecoded_size\tdecoded_sha256\n")
    for name, stream, path, enc, wire, decoded in expected:
        f.write("%s\t%d\t%s\t%s\t%d\t%s\t%d\t%s\n" % (
            name, stream, path, enc, len(wire), hashlib.sha256(wire).hexdigest(),
            len(decoded), hashlib.sha256(decoded).hexdigest()))
# Detection rules: every marker, with both body keywords, under both the
# "http" (HTTP/1 and HTTP/2) and the "http2" rule header.
sid = 9910000
with open(os.path.join(out_dir, "detect.rules"), "w") as f:
    for name, stream, *_ in expected:
        for pos in POSITIONS:
            for proto in ("http", "http2"):
                for kw in ("file.data", "http.response_body"):
                    sid += 1
                    f.write('alert %s any any -> any any (msg:"det %s %s %s %d %s"; flow:to_client; '
                            '%s; content:"%s"; sid:%d; rev:1;)\n'
                            % (proto, proto, kw, name, stream, pos, kw, marker(name, stream, pos).decode(), sid))

print("wrote %d packets, %d sessions, %d streams" % (len(pkts), len(cases), len(expected)))
