#!/usr/bin/env python3
"""Minimal h2c (prior knowledge) client for tests/h2c_e2e.sh, standard library only.

  h2c_client.py HOST PORT COUNT SIZE

Sends COUNT POSTs to /api?id=p<i> on one connection, each with a SIZE-byte body that
starts with "req-id=p<i>-". The DATA frames of all streams are interleaved and the last
frame of every stream goes out in one write, so the bodies of several streams end in
the same TCP segment: the case where each capture alert carries several pktvars.
Keep COUNT * SIZE under 65535 (the initial flow-control window; no WINDOW_UPDATE wait).
"""
import socket
import struct
import sys

host, port, count, size = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
assert count * size < 65535, "COUNT * SIZE must stay under the initial window"


def frame(ftype, flags, stream, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([ftype, flags]) + struct.pack(">I", stream) + payload


def hpack_int(n):  # 7-bit prefix, no Huffman flag
    if n < 127:
        return bytes([n])
    out, n = [127], n - 127
    while n >= 128:
        out.append(n % 128 + 128)
        n //= 128
    return bytes(out + [n])


def literal(name, value):  # literal header field without indexing, new name
    name, value = name.encode(), value.encode()
    return b"\x00" + hpack_int(len(name)) + name + hpack_int(len(value)) + value


sock = socket.create_connection((host, port), timeout=10)
out = [b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", frame(4, 0, 0)]  # preface, empty SETTINGS
bodies = {}
for i in range(1, count + 1):
    sid = 2 * i - 1
    body = ("req-id=p%d-" % i).encode()
    bodies[sid] = body + b"x" * (size - len(body))
    block = b"".join([literal(":method", "POST"), literal(":scheme", "http"),
                      literal(":path", "/api?id=p%d" % i), literal(":authority", "%s:%d" % (host, port)),
                      literal("content-type", "text/plain"), literal("content-length", str(size)),
                      literal("user-agent", "h2c_client")])
    out.append(frame(1, 0x4, sid, block))  # HEADERS, END_HEADERS
sock.sendall(b"".join(out))
# all but the last 100 bytes of each body, interleaved in 1000-byte frames
chunks = {}
for sid, b in bodies.items():
    head = b[:-100]
    chunks[sid] = [head[j:j + 1000] for j in range(0, len(head), 1000)]
while any(chunks.values()):
    sock.sendall(b"".join(frame(0, 0, sid, c.pop(0)) for sid, c in chunks.items() if c))
# the last 100 bytes of every body, END_STREAM, in a single write
sock.sendall(b"".join(frame(0, 0x1, sid, b[-100:]) for sid, b in bodies.items()))

done, buf = set(), b""
while len(done) < count:
    data = sock.recv(65536)
    if not data:
        break
    buf += data
    while len(buf) >= 9:
        length = int.from_bytes(buf[:3], "big")
        if len(buf) < 9 + length:
            break
        ftype, flags, sid = buf[3], buf[4], int.from_bytes(buf[5:9], "big") & 0x7FFFFFFF
        payload, buf = buf[9:9 + length], buf[9 + length:]
        if ftype == 4 and not flags & 0x1:
            sock.sendall(frame(4, 0x1, 0))  # SETTINGS ACK
        elif ftype == 6 and not flags & 0x1:
            sock.sendall(frame(6, 0x1, 0, payload))  # PING ACK
        elif ftype in (0, 1) and flags & 0x1:
            done.add(sid)
        elif ftype == 7:
            sys.exit("GOAWAY from the server")
sock.sendall(frame(7, 0, 0, struct.pack(">II", 2 * count - 1, 0)))
sock.close()
print("h2c_client: %d of %d responses" % (len(done), count))
sys.exit(0 if len(done) == count else 1)
