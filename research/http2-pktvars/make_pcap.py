#!/usr/bin/env python3
"""Synthetic cleartext HTTP/2 connections for the pktvars checks (needs scapy).

usage: make_pcap.py OUT.pcap
The path of every stream is /<case>/<stream>; in the multi-* cases the bodies
name their own stream, so check.py can tell which alert a value belongs to.
"""
import struct
import sys

from scapy.all import IP, TCP, Ether, wrpcap

CLIENT, SERVER = "10.2.0.10", "10.2.0.20"
DATA, HEADERS, SETTINGS, WINDOW_UPDATE = 0x0, 0x1, 0x4, 0x8
END_STREAM, END_HEADERS, ACK = 0x1, 0x4, 0x1
BIG_WINDOW = 0x7FFFFFFF
packets, clock, port = [], 1.7e9, 40000


def frame(ftype, flags, stream, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([ftype, flags]) + struct.pack(">I", stream) + payload


def hpack(headers):  # literal fields, no Huffman; every name and value is under 127 bytes
    return b"".join(b"\x00" + bytes([len(n)]) + n.encode() + bytes([len(v)]) + v.encode() for n, v in headers)


CLIENT_START = (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(SETTINGS, 0, 0, struct.pack(">HI", 4, BIG_WINDOW))
                + frame(WINDOW_UPDATE, 0, 0, struct.pack(">I", BIG_WINDOW - 65535)))
SERVER_START = frame(SETTINGS, 0, 0) + frame(SETTINGS, ACK, 0)


def request(case, stream):
    return frame(HEADERS, END_HEADERS, stream, hpack([(":method", "POST"), (":scheme", "http"),
                                                      (":authority", "h2.example"), (":path", f"/{case}/{stream}")]))


def response(stream):
    return frame(HEADERS, END_HEADERS, stream, hpack([(":status", "200")]))


def data(stream, body, size=16384):
    return b"".join(frame(DATA, END_STREAM if o + size >= len(body) else 0, stream, body[o:o + size])
                    for o in range(0, len(body), size))


def connection(segments):
    """segments: (from_client, bytes), one TCP segment each; every one is ACKed."""
    global clock, port
    port += 1
    seq = {True: 1000, False: 5000}

    def send(client, flags, payload=b""):
        global clock
        src, dst, sport, dport = (CLIENT, SERVER, port, 80) if client else (SERVER, CLIENT, 80, port)
        p = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, seq=seq[client],
                                               ack=seq[not client], window=65535)
        p = p / payload if payload else p
        p.time = clock
        clock += 0.001
        packets.append(p)
        seq[client] += len(payload) + (1 if set(flags) & set("SF") else 0)

    send(True, "S"), send(False, "SA"), send(True, "A")
    for client, payload in [(True, CLIENT_START), (False, SERVER_START)] + segments:
        send(client, "PA", payload)
        send(not client, "A")
    send(True, "FA"), send(False, "FA"), send(True, "A")


def multi(case, streams, data_order=None):
    """All bodies of a direction complete in one packet."""
    order = data_order or streams
    connection([(True, b"".join(request(case, i) for i in streams)),
                (True, b"".join(data(i, f"REQ-{case}-{i}".encode()) for i in order)),
                (False, b"".join(response(i) for i in streams)
                 + b"".join(data(i, f"RSP-{case}-{i}".encode()) for i in order))])


def length(case, body, frame_size, segment=1460):
    """One stream; the body goes out in frames of frame_size and TCP segments of segment."""
    def cut(client, raw):
        return [(client, raw[o:o + segment]) for o in range(0, len(raw), segment)]
    raw = data(1, body, frame_size)
    connection([(True, request(case, 1))] + cut(True, raw) + [(False, response(1))] + cut(False, raw))


def odd(n):
    return [2 * k + 1 for k in range(n)]


multi("multi-1", [1])
multi("multi-2", odd(2))
multi("multi-10", odd(10))
multi("multi-5-shuffled", odd(5), [9, 1, 5, 3, 7])
multi("multi-15", odd(15))
multi("multi-20", odd(20))
for size, frame_size in ((800, 100), (20000, 100), (20000, 1000), (20000, 16384), (70000, 16384)):
    length(f"len-{size}-frame-{frame_size}", b"x" * size, frame_size, 109 if size == 800 else 1460)
length("text-utf8", '{"name":"王小明","id":42}'.encode(), 16384)
length("text-escaped", b'{"name":"\\u738b\\u5c0f\\u660e","id":42}', 16384)
length("text-binary", b"a\tb\nc\r\n\x00\xff", 16384)
wrpcap(sys.argv[1], packets)
