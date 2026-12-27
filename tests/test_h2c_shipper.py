#!/usr/bin/env python3
"""Unit tests for configs/h2c_shipper.py (stdlib only): python3 tests/test_h2c_shipper.py"""
import contextlib
import importlib.util
import io
import json
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
for path in (os.path.join(HERE, "..", "configs", "h2c_shipper.py"), "/etc/suricata/h2c_shipper.py"):
    if os.path.exists(path):
        spec = importlib.util.spec_from_file_location("h2c_shipper", path)
        s = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(s)
        break
else:
    raise SystemExit("h2c_shipper.py not found")


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def alert(sid, stream, values, name, flow=1, ts="2026-12-27T01:02:03.000001+0000"):
    return {"event_type": "alert", "flow_id": flow, "timestamp": ts,
            "alert": {"signature_id": sid}, "http": {"http2": {"stream_id": stream}},
            "metadata": {"pktvars": [{name: v} for v in values]}}


def http(stream, flow=1, url="/s/page.html?a=1", headers=None, resp_headers=None):
    return {"event_type": "http", "flow_id": flow, "timestamp": "2026-12-27T01:02:03.500000+0000",
            "src_ip": "10.0.0.1", "src_port": 51000, "dest_ip": "10.0.0.2", "dest_port": 8080,
            "http": {"hostname": "app.local", "url": url, "http_method": "POST", "status": 200,
                     "length": 19, "http2": {"stream_id": stream},
                     "request_headers": headers if headers is not None else [
                         {"name": ":method", "value": "POST"}, {"name": ":authority", "value": "app.local"},
                         {"name": "user-agent", "value": "ua/1"}, {"name": "content-length", "value": "11"},
                         {"name": "cookie", "value": "sid=1"}],
                     "response_headers": resp_headers if resp_headers is not None else [
                         {"name": ":status", "value": "200"}, {"name": "content-type", "value": "application/json"}]}}


class PairingTest(unittest.TestCase):
    def test_alert_k_owns_value_k_from_the_end(self):
        # one packet completes streams 1, 3, 5: values ascending, alerts written newest first
        clock = Clock()
        j = s.Joiner(hold_secs=2, clock=clock)
        vals = ["body-1", "body-3", "body-5"]
        for stream in (5, 3, 1):
            j.add(alert(s.REQ_SID, stream, vals, "reqbody"))
        for stream in (1, 3, 5):
            j.add(http(stream))
        clock.t = 2
        got = {e["http"]["http2"]["stream_id"]: req for e, req, _ in j.ready()}
        self.assertEqual(got, {1: "body-1", 3: "body-3", 5: "body-5"})
        self.assertEqual(j.unpaired, 0)

    def test_groups_are_per_flow_timestamp_and_sid(self):
        clock = Clock()
        j = s.Joiner(hold_secs=0, clock=clock)
        j.add(alert(s.REQ_SID, 1, ["req-1"], "reqbody"))
        j.add(alert(s.RESP_SID, 1, ["resp-1"], "respbody"))           # other sid: own group
        j.add(alert(s.REQ_SID, 1, ["other-flow"], "reqbody", flow=2))  # other flow: own group
        j.add(http(1))
        j.add(http(1, flow=2))
        out = j.ready()
        self.assertEqual([(r, p) for _, r, p in out], [("req-1", "resp-1"), ("other-flow", None)])

    def test_alerts_cut_by_packet_alert_max_still_pair(self):
        # 4 values, only the 2 newest streams got an alert
        clock = Clock()
        j = s.Joiner(hold_secs=0, clock=clock)
        vals = ["b1", "b3", "b5", "b7"]
        j.add(alert(s.RESP_SID, 7, vals, "respbody"))
        j.add(alert(s.RESP_SID, 5, vals, "respbody"))
        j.add(http(5))
        j.add(http(7))
        self.assertEqual([p for _, _, p in j.ready()], ["b5", "b7"])

    def test_waits_for_late_alert_within_hold(self):
        clock = Clock()
        j = s.Joiner(hold_secs=2, clock=clock)
        j.add(http(1))
        clock.t = 1
        self.assertEqual(j.ready(), [])
        j.add(alert(s.RESP_SID, 1, ["late"], "respbody"))
        clock.t = 2
        self.assertEqual([p for _, _, p in j.ready()], ["late"])

    def test_http1_events_stream_0_and_other_alerts_are_ignored(self):
        j = s.Joiner(hold_secs=0)
        j.add({"event_type": "http", "flow_id": 1, "http": {"url": "/"}})
        j.add({"event_type": "http", "flow_id": 1, "http": {"version": "2", "http2": {"stream_id": 0}}})
        j.add({"event_type": "alert", "flow_id": 1, "alert": {"signature_id": 1}})
        self.assertEqual(j.ready(), [])


class ParseLineTest(unittest.TestCase):
    def test_alert_fast_path_matches_full_decode(self):
        # a header and a body value that look like the fields, as EVE escapes them
        e = alert(s.RESP_SID, 7, ['x "stream_id":9 "flow_id":3 \u4e2d', "b2"], "respbody", flow=42)
        e["http"]["request_headers"] = [{"name": "x", "value": '"signature_id":1'}]
        raw = json.dumps(e, separators=(",", ":")).encode()
        got = s.parse_line(raw)
        self.assertEqual(got["flow_id"], 42)
        self.assertEqual(got["timestamp"], e["timestamp"])
        self.assertEqual(got["alert"]["signature_id"], s.RESP_SID)
        self.assertEqual(got["http"]["http2"]["stream_id"], 7)
        j = s.Joiner(hold_secs=0)   # pktvars are decoded by Joiner, once per packet
        j.add(got)
        j.add(http(7, flow=42))
        self.assertEqual([p for _, _, p in j.ready()], ["b2"])

    def test_other_lines_are_skipped(self):
        other = alert(1, 1, ["v"], "respbody")
        self.assertIsNone(s.parse_line(json.dumps(other, separators=(",", ":")).encode()))
        self.assertIsNone(s.parse_line(b'{"event_type":"stats","stats":{}}'))
        h = http(3)
        self.assertEqual(s.parse_line(json.dumps(h, separators=(",", ":")).encode()), h)


class WorkerTest(unittest.TestCase):
    def test_shard_keeps_a_flow_together_and_skips_other_lines(self):
        line = lambda e: json.dumps(e, separators=(",", ":")).encode()
        for flow in (1, 2, 7, 2 ** 52 + 3):
            got = {s.shard_of(line(http(1, flow=flow)), 3),
                   s.shard_of(line(alert(s.REQ_SID, 1, ["b"], "reqbody", flow=flow)), 3)}
            self.assertEqual(got, {flow % 3})
        self.assertIsNone(s.shard_of(b'{"event_type":"stats","stats":{}}', 3))

    @unittest.skipUnless(hasattr(os, "fork"), "select() on a pipe needs a POSIX system")
    def test_worker_sends_what_it_holds_when_the_pipe_closes(self):
        r, w = os.pipe()
        lines = [alert(s.REQ_SID, 1, ["body-1"], "reqbody"), http(1)]
        os.write(w, b"".join(json.dumps(e, separators=(",", ":")).encode() + b"\n" for e in lines))
        os.close(w)
        old = {k: os.environ.get(k) for k in ("H2C_PRINT", "ENABLE_RAW_CAPTURE", "H2C_HOLD_SECS")}
        os.environ.update(H2C_PRINT="true", ENABLE_RAW_CAPTURE="true", H2C_HOLD_SECS="60")
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                s.run_worker(r)   # hold time 60 s, but the pipe closed: flushed at once
        finally:
            os.close(r)
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.assertIn('request_body="body-1"', out.getvalue())


class FormatTest(unittest.TestCase):
    def test_message_matches_lua_layout(self):
        f = s.Formatter(req_max=5, resp_max=1024, redact=True, raw_capture=True)
        m = f.message(http(1), '{"a":"x/y"}', '{"ok":true}')
        self.assertTrue(m.startswith('time="2026-12-27T01:02:03Z" src="10.0.0.1" dest="10.0.0.2" '
                                     'src_port=51000 dest_port=8080 http_method="POST" version="HTTP/2" '
                                     'uri_path="/s/page.html" uri_query="a=1" file_extension="html" '
                                     'url_domain="app.local" '), m)
        self.assertIn('http_user_agent="ua/1"', m)
        self.assertIn('cookie="[REDACTED]"', m)
        self.assertIn('host="app.local"', m)              # :authority when there is no Host header
        # bytes_in = regular headers ("Name: Value\r\n") + Content-Length
        req_hdr = len("user-agent: ua/1\r\n") + len("content-length: 11\r\n") + len("cookie: sid=1\r\n")
        self.assertIn("bytes_in=%d " % (req_hdr + 11), m)
        self.assertIn('body_bytes_out="19" body_bytes_in="11"', m)
        # raw fragment: lua-json escaping, request body cut to req_max
        self.assertIn(' request_body="{\\"a\\":"', m)
        self.assertIn(' response_body="{\\"ok\\":true}"', m)
        self.assertIn('request_header="user-agent: ua\\/1\\r\\ncontent-length: 11\\r\\ncookie: sid=1\\r\\n\\r\\n"', m)
        self.assertTrue(m.endswith('response_body="{\\"ok\\":true}"'))

    def test_no_raw_fragment_by_default(self):
        m = s.Formatter().message(http(1), "x", "y")
        self.assertTrue(m.endswith('x_client_ip="" x_real_ip=""'), m)

    def test_missing_bodies_are_empty(self):
        m = s.Formatter(raw_capture=True).message(http(1), None, None)
        self.assertTrue(m.endswith('request_body="" response_body=""'), m)


class GroupTest(unittest.TestCase):
    def test_pktvars_decoded_once_per_packet(self):
        clock = Clock()
        j = s.Joiner(hold_secs=0, clock=clock)
        vals = ["b1", "b3", "b5"]
        line = lambda st: json.dumps(alert(s.REQ_SID, st, vals, "reqbody"), separators=(",", ":")).encode()
        first = s.parse_line(line(5))
        j.add(first)
        later = [s.parse_line(line(3)), s.parse_line(line(1))]
        for e in later:
            e["pktvars_raw"] = b"not json"   # would fail if decoded again
            j.add(e)
        for st in (1, 3, 5):
            j.add(http(st))
        self.assertEqual([r for _, r, _ in j.ready()], ["b1", "b3", "b5"])


class FollowerTest(unittest.TestCase):
    def test_reads_in_order_and_deletes_finished_files(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, "h2c-eve-1.json"), os.path.join(d, "h2c-eve-2.json")
            with open(a, "wb") as f:
                f.write(json.dumps({"n": 1}).encode() + b'\n{"n": 2')   # last line not finished yet
            fol = s.Follower(os.path.join(d, "h2c-eve-*.json"))
            self.assertEqual(fol.lines(), [b'{"n": 1}'])
            with open(a, "ab") as f:
                f.write(b"}\n")
            self.assertEqual(fol.lines(), [b'{"n": 2}'])
            self.assertEqual(fol.lines(), [])          # no newer file: keep the current one
            self.assertTrue(os.path.exists(a))
            with open(b, "wb") as f:
                f.write(b'{"n": 3}\n')
            self.assertEqual(fol.lines(), [])          # done with a
            self.assertFalse(os.path.exists(a))
            self.assertEqual(fol.lines(), [b'{"n": 3}'])
            fol.f.close()


if __name__ == "__main__":
    unittest.main(verbosity=1)
