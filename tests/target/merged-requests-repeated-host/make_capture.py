#!/usr/bin/env python3
"""Regenerate capture.pcap for this target (standard library only).

One keep-alive HTTP/1.1 connection carries two requests, A then B. The capture
lacks the TCP segment that holds the end of request A's headers, as when the
sensor loses a packet that the server still received. Suricata reports a
reassembly gap and libhtp keeps parsing: request B's header lines land in
request A's transaction, and every header both requests carry is joined with
", " (Host, User-Agent, Referer, ...).

Usage: python3 make_capture.py   (writes capture.pcap next to this file)
"""
import os
import struct

CLIENT, SERVER = bytes([192, 0, 2, 10]), bytes([198, 51, 100, 20])
CLIENT_PORT, SERVER_PORT = 40000, 80
HOST = "app.example.test"
SYN, ACK, PSH_ACK, FIN_ACK, SYN_ACK = 0x02, 0x10, 0x18, 0x11, 0x12
# 2026-01-01T00:00:00Z. The expected http.log line carries this time.
EPOCH = 1767225600


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def packet(src, dst, sport, dport, seq, ack, flags, payload=b""):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp) + len(payload))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp + payload)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(payload), 1, 0x4000, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    ethernet = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
    return ethernet + ip + tcp + payload


def request(path, accept, referer):
    cookie = "session=" + "x" * 1800  # pushes the header block past one segment
    return (
        "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\nUser-Agent: fixture-client/1.0\r\n"
        "Accept: %s\r\nReferer: %s\r\nCookie: %s\r\nX-Requested-With: XMLHttpRequest\r\n\r\n"
        % (path, HOST, accept, referer, cookie)
    ).encode()


def response(body):
    head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body)
    return head.encode() + body


def build():
    req_a = request("/api/a", "application/json", "https://%s/index.html" % HOST)
    req_b = request("/static/b.woff2", "*/*", "https://%s/static/site.css" % HOST)
    packets = []
    client_seq, server_seq = 1000, 5000

    def from_client(flags, data=b"", captured=True):
        nonlocal client_seq
        if captured:
            packets.append(packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, client_seq, server_seq, flags, data))
        client_seq += len(data) + (1 if flags & 0x03 else 0)

    def from_server(flags, data=b""):
        nonlocal server_seq
        packets.append(packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, server_seq, client_seq, flags, data))
        server_seq += len(data) + (1 if flags & 0x03 else 0)

    packets.append(packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, client_seq, 0, SYN))
    client_seq += 1
    from_server(SYN_ACK)
    from_client(ACK)

    from_client(PSH_ACK, req_a[:1400])
    from_client(PSH_ACK, req_a[1400:], captured=False)  # the lost segment
    from_server(ACK)
    from_server(PSH_ACK, response(b'{"a":1}'))
    from_client(ACK)

    from_client(PSH_ACK, req_b[:1400])
    from_client(PSH_ACK, req_b[1400:])
    from_server(ACK)
    from_server(PSH_ACK, response(b"FONTFONTFONT"))
    from_client(ACK)

    from_client(FIN_ACK)
    from_server(FIN_ACK)
    from_client(ACK)
    return packets


def main():
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "capture.pcap")
    with open(out, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, pkt in enumerate(build()):
            f.write(struct.pack("<IIII", EPOCH, i * 1000, len(pkt), len(pkt)) + pkt)
    print("wrote", out)


if __name__ == "__main__":
    main()
