#!/usr/bin/env bash
# End-to-end check of the h2c output on a Docker host (not part of test.sh):
#   nginx (HTTP/1.1 and h2c on :8080) <- curl / h2load
#   the sensor image captures nginx's eth0 -> syslog sink (TCP 514) -> checks
#
#   IMAGE=<sensor image> tests/h2c_e2e.sh
# Needs Docker and the images nginx:alpine, curlimages/curl, python:3.12-alpine and,
# for the load step, h2load:local (research/http2-body-bench/h2load.Dockerfile).
set -euo pipefail

IMAGE="${IMAGE:?sensor image, e.g. ghcr.io/reflective-technology/suricata:<tag>}"
N="${N:-30}"            # multiplexed GETs on one curl connection
P="${P:-12}"            # POSTs of h2c_client.py on one connection (P * 5000 < 65535)
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOAD="${LOAD:-2000}"    # requests of the h2load step (0 = skip)
NET=h2c-e2e
work=""
cleanup() {
  docker rm -f h2c-e2e-suricata h2c-e2e-nginx h2c-e2e-sink >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  if [ -n "$work" ] && [ -n "${KEEP:-}" ]; then rm -rf "$KEEP"; cp -r "$work" "$KEEP"; fi
  [ -n "$work" ] && rm -rf "$work"
  return 0
}
trap cleanup EXIT
cleanup
work="$(mktemp -d)"
chmod 777 "$work"

cat > "$work/nginx.conf" <<'EOF'
server {
    listen 8080;
    http2 on;                      # h2c with prior knowledge, HTTP/1.1 otherwise
    access_log off;
    keepalive_requests 1000000;
    location /echo { default_type text/plain; return 200 "resp-id=$arg_id-end\n"; }
    location /utf8 { default_type text/plain; return 200 "id=$arg_id 中文\n"; }
    location /api  { proxy_pass http://127.0.0.1:8082; }   # nginx reads the whole body
}
server {
    listen 127.0.0.1:8082;
    access_log off;
    location / { default_type application/json; return 200 '{"ok":true,"id":"$arg_id"}'; }
}
EOF

cat > "$work/sink.py" <<'EOF'
import socketserver
class H(socketserver.StreamRequestHandler):
    def handle(self):
        with open("/out/syslog.txt", "ab") as f:
            for line in self.rfile:
                f.write(line); f.flush()
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(("0.0.0.0", 514), H).serve_forever()
EOF

docker network create "$NET" >/dev/null
docker run -d --name h2c-e2e-sink --network "$NET" -v "$work:/out" python:3.12-alpine \
  python3 -u /out/sink.py >/dev/null
docker run -d --name h2c-e2e-nginx --network "$NET" \
  -v "$work/nginx.conf:/etc/nginx/conf.d/default.conf:ro" nginx:alpine >/dev/null
sink_ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" h2c-e2e-sink)
docker run -d --name h2c-e2e-suricata --network container:h2c-e2e-nginx \
  --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_NICE \
  -e SYSLOG_HOST="$sink_ip" -e SYSLOG_PORT=514 \
  -e ENABLE_H2C_LOG=true -e ENABLE_RAW_CAPTURE=true \
  -e HTTP_BODY_MAX_SIZE=1024 -e HTTP_REQUEST_BODY_MAX_SIZE=5120 -e HTTP_RESPONSE_BODY_MAX_SIZE=1024 \
  "$IMAGE" -i eth0 >/dev/null

for _ in $(seq 1 120); do
  docker logs h2c-e2e-suricata 2>&1 | grep -q "Engine started\|threads created" && break
  sleep 1
done
sleep 3

curl() { docker run --rm --network "$NET" curlimages/curl:latest -sS -o /dev/null "$@"; }
# HTTP/1.1: still the Lua script's
curl -d "h1-body-id=h1" "http://h2c-e2e-nginx:8080/api?id=h1"
# h2c, one connection, P POSTs with 5000-byte bodies (request capture limit 5120), the
# last DATA frame of every stream in one segment (several pktvars per alert)
docker run --rm --network "$NET" -v "$HERE:/t:ro" python:3.12-alpine \
  python3 -I /t/h2c_client.py h2c-e2e-nginx 8080 "$P" 5000
# h2c, one connection, N GETs multiplexed
curl -Z --parallel-max "$N" --http2-prior-knowledge "http://h2c-e2e-nginx:8080/echo?id=g[1-$N]"
curl --http2-prior-knowledge "http://h2c-e2e-nginx:8080/utf8?id=u1"
if [ "$LOAD" -gt 0 ]; then
  # h2load -i: every client goes through the whole list, so with 2 clients each URI twice
  for i in $(seq 1 $((LOAD / 2))); do echo "http://h2c-e2e-nginx:8080/echo?id=l$i"; done > "$work/uris.txt"
  docker run --rm --network "$NET" -v "$work:/w:ro" --entrypoint h2load h2load:local \
    -n "$LOAD" -c 2 -m 20 -i /w/uris.txt > "$work/h2load.txt" 2>&1
  grep -E "^requests:" "$work/h2load.txt"
fi

sleep 8   # H2C_HOLD_SECS (2) and the shipper's polling
docker exec h2c-e2e-suricata sh -c 'ls -l /var/log/suricata/ | grep h2c-eve; cat /etc/suricata/rules/h2c.rules | grep -c "^alert"'
[ -n "${KEEP:-}" ] && docker exec h2c-e2e-suricata sh -c 'cat /var/log/suricata/h2c-eve-*.json' > "$work/eve.json"
[ -n "${KEEP:-}" ] && docker logs h2c-e2e-suricata > "$work/suricata.log" 2>&1
python3 - "$work/syslog.txt" "$N" "$LOAD" "$P" <<'EOF'
import json, re, sys
path, n, load, p = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
FIELD = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')
msgs = []
for line in open(path, encoding="utf-8", errors="replace"):
    body = line.split(" pcap: ", 1)[1]
    f = {}
    for k, v in FIELD.findall(body):
        f.setdefault(k, json.loads(v) if k.endswith(("_body", "_header")) else v.strip('"'))
    msgs.append(f)
h2 = [m for m in msgs if m["version"] == "HTTP/2"]
h1 = [m for m in msgs if m["version"] != "HTTP/2"]
ok = True
def check(cond, what):
    global ok
    print(("ok   " if cond else "FAIL ") + what)
    ok &= cond
check(any(m.get("uri_query") == "id=h1" for m in h1), "HTTP/1.1 request still logged by Lua")
check(not any(m.get("uri_query") == "id=h1" for m in h2), "HTTP/1.1 request not logged again as HTTP/2")
check(all(m.get("uri_path") for m in h2), "no message without a request (stream 0)")
by_q = {}
for m in h2:
    by_q.setdefault(m["uri_query"], []).append(m)
dups = sum(1 for m in {(m["src_port"], m["uri_query"]) for m in h2}) != len(h2)
check(not dups, "no h2c transaction logged twice")
post = [by_q.get("id=p%d" % i, [None])[0] for i in range(1, p + 1)]
check(all(post), "all %d POSTs logged (%d)" % (p, sum(1 for m in post if m)))
post = [m for m in post if m]
req_ok = sum(1 for m in post if m["request_body"].startswith("req-id=%s-" % m["uri_query"][3:]))
check(req_ok == len(post), "request body belongs to its own stream: %d of %d" % (req_ok, len(post)))
check(all(len(m["request_body"]) == 5000 for m in post), "request bodies whole (5000 bytes, limit 5120): %s"
      % sorted({len(m["request_body"]) for m in post}))
resp_ok = sum(1 for m in post if m["response_body"] == '{"ok":true,"id":"%s"}' % m["uri_query"][3:])
check(resp_ok == len(post), "POST response body belongs to its stream: %d of %d" % (resp_ok, len(post)))
gets = [by_q.get("id=g%d" % i, [None])[0] for i in range(1, n + 1)]
check(all(gets), "all %d multiplexed GETs logged (%d)" % (n, sum(1 for m in gets if m)))
g_ok = sum(1 for m in gets if m and m["response_body"] == "resp-id=%s-end\n" % m["uri_query"][3:])
check(g_ok == n, "GET response body belongs to its stream: %d of %d" % (g_ok, n))
check(all(m["request_body"] == "" for m in gets if m), "GETs have an empty request body")
u = by_q.get("id=u1", [None])[0]
check(u is not None and u["response_body"].startswith("id=u1 ") and "\u4e2d" not in u["response_body"],
      "UTF-8 response body: non-ASCII bytes become '.' (%r)" % (u and u["response_body"]))
if load:
    ls = [m for i in range(1, load // 2 + 1) for m in by_q.get("id=l%d" % i, [])]
    l_ok = sum(1 for m in ls if m["response_body"] == "resp-id=%s-end\n" % m["uri_query"][3:])
    check(len(ls) == load, "h2load: %d of %d logged" % (len(ls), load))
    check(l_ok == len(ls), "h2load: response body belongs to its stream: %d of %d (%d empty)"
          % (l_ok, len(ls), sum(1 for m in ls if m["response_body"] == "")))
print("%d messages: %d HTTP/1.1, %d HTTP/2" % (len(msgs), len(h1), len(h2)))
sys.exit(0 if ok else 1)
EOF
