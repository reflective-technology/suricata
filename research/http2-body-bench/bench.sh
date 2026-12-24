#!/usr/bin/env bash
# Load test: what does keeping HTTP/2 bodies cost Suricata at a given request rate?
#
#   ./bench.sh MODE RATE [DURATION]
#     MODE      baseline | pktvars | filestore
#     RATE      total requests per second (80 % GET, 20 % POST)
#     DURATION  seconds of load, default 45
#   IMAGE=<suricata image> ./bench.sh ...      default cybereyes suricata 7.0.15
#   WORKERS=8        af-packet worker threads, default 2
#   CPUS=8           CPU limit of the Suricata container, default WORKERS
#   RPS_PER_CONN=100 requests per second on each connection; higher means fewer
#                    connections, so fewer flows to spread over the workers
#   STREAMS=10       concurrent streams per connection
#   RING=100000      af-packet ring-size, packets per worker; default: not set, as in
#                    the production config
#
# nginx serves cleartext HTTP/2 (h2c) on :8080: static files for GET, and POST
# /api proxied to a second server block, so nginx reads the whole request body
# before it answers. Suricata runs configs/suricata.yaml and configs/rules (the
# production config) limited to CPUS CPUs, capturing nginx's eth0 with af-packet
# and WORKERS worker threads, plus per mode:
#   baseline   nothing more
#   pktvars    pktvars.rules: the first 5120 bytes of request bodies and 1024 of
#              response bodies into alert metadata.pktvars
#   filestore  file-store v2 for every HTTP/2 body (noalert rules) and the files
#              EVE type
# h2load generates the load. Suricata writes to a Docker volume (the file-store
# output is too big to copy out); analyze.py summarizes it in place. Results go
# to results/<image tag>/<mode>-<rate>-w<workers>-c<connections>[-ring<size>]/.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
MODE="${1:?mode}"
RATE="${2:?rate}"
DURATION="${3:-45}"
IMAGE="${IMAGE:-public.ecr.aws/zuin/cybereyes/suricata:7.0.15}"
NGINX_IMAGE="${NGINX_IMAGE:-nginx:alpine}"
TAG="${IMAGE##*:}"
WORKERS="${WORKERS:-2}"
CPUS="${CPUS:-$WORKERS}"
RPS_PER_CONN="${RPS_PER_CONN:-100}"
STREAMS="${STREAMS:-10}"
RING="${RING:-}"
# 80 % GET, 20 % POST
get_rps=$(( RATE * 8 / 10 )); post_rps=$(( RATE - get_rps ))
get_clients=$(( (get_rps + RPS_PER_CONN - 1) / RPS_PER_CONN ))
post_clients=$(( (post_rps + RPS_PER_CONN - 1) / RPS_PER_CONN ))
CONNS=$(( get_clients + post_clients ))
OUT="$HERE/results/$TAG/$MODE-$RATE-w$WORKERS-c$CONNS${RING:+-ring$RING}"
NET=h2bench
VOL=h2bench-logs

case "$MODE" in baseline|pktvars|filestore) ;; *) echo "unknown mode $MODE" >&2; exit 2 ;; esac

work="$(mktemp -d)"
cleanup() {
  [ -n "${sampler:-}" ] && kill "$sampler" 2>/dev/null || true
  docker rm -f h2bench-suricata h2bench-nginx >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  docker volume rm "$VOL" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
docker rm -f h2bench-suricata h2bench-nginx >/dev/null 2>&1 || true
docker network rm "$NET" >/dev/null 2>&1 || true
docker volume rm "$VOL" >/dev/null 2>&1 || true
docker image inspect h2load:local >/dev/null 2>&1 || docker build -q --network host -t h2load:local -f "$HERE/h2load.Dockerfile" "$HERE" >/dev/null

# --- content -----------------------------------------------------------------
mkdir -p "$work/html/s" "$work/conf" "$work/extra" "$work/load"
python3 - "$work/html/s" "$work/load" <<'PY'
import json, os, random, sys
html, load = sys.argv[1], sys.argv[2]
rnd = random.Random(7)
words = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "<div>", "</div>", "\n", "{\"id\":"]
def text(n):
    # nginx replaces __ID__ with $request_id, so every text response is different
    # (file-store names files by sha256: identical bodies would be stored once)
    return b"__ID__ " + " ".join(rnd.choice(words) for _ in range(n // 4)).encode()[:n - 7]
open(os.path.join(html, "page.html"), "wb").write(text(8_000))      # gzip
open(os.path.join(html, "list.json"), "wb").write(text(40_000))     # gzip
open(os.path.join(html, "app.js"), "wb").write(text(120_000))       # gzip
open(os.path.join(html, "img.png"), "wb").write(bytes(rnd.getrandbits(8) for _ in range(30_000)))
open(os.path.join(html, "tiny.txt"), "wb").write(b"ok\n")
body = {"user": "u%d" % 1, "items": [{"id": i, "note": "n" * 40} for i in range(40)]}
open(os.path.join(load, "post.json"), "wb").write(json.dumps(body).encode()[:2048].ljust(2048, b" "))
PY
chmod -R a+rX "$work/html"
cat > "$work/load/get-uris.txt" <<'EOF'
http://h2bench-nginx:8080/s/page.html
http://h2bench-nginx:8080/s/list.json
http://h2bench-nginx:8080/s/app.js
http://h2bench-nginx:8080/s/img.png
http://h2bench-nginx:8080/s/tiny.txt
EOF

cat > "$work/conf/default.conf" <<'EOF'
server {
    listen 8080;
    http2 on;
    keepalive_requests 10000000;
    http2_max_concurrent_streams 256;
    root /usr/share/nginx/html;
    gzip on;
    gzip_types text/plain text/html application/json application/javascript;
    sub_filter '__ID__' '$request_id';
    sub_filter_types text/plain application/json application/javascript;
    access_log off;
    location /api {
        # proxying makes nginx read the whole request body first
        proxy_pass http://127.0.0.1:8081;
    }
}
server {
    listen 127.0.0.1:8081;
    access_log off;
    location / {
        default_type application/json;
        return 200 '{"ok":true,"id":42}';
    }
}
EOF

# --- Suricata config for the mode -------------------------------------------
cp "$REPO/configs/suricata.yaml" "$work/extra/suricata.yaml"
cat > "$work/extra/pktvars.rules" <<'EOF'
alert http2 any any -> any any (msg:"BENCH h2 request body"; flow:to_server; http.request_body; pcre:"/^(?P<pkt_reqbody>.{1,5120})/s"; sid:9990030; rev:1;)
alert http2 any any -> any any (msg:"BENCH h2 response body"; flow:to_client; http.response_body; pcre:"/^(?P<pkt_respbody>.{1,1024})/s"; sid:9990031; rev:1;)
EOF
cat > "$work/extra/filestore.rules" <<'EOF'
alert http2 any any -> any any (msg:"BENCH h2 store request body"; flow:to_server; filestore; noalert; sid:9990040; rev:1;)
alert http2 any any -> any any (msg:"BENCH h2 store response body"; flow:to_client; filestore; noalert; sid:9990041; rev:1;)
EOF
python3 - "$work/extra/suricata.yaml" "$MODE" <<'PY'
import sys
path, mode = sys.argv[1], sys.argv[2]
s = open(path).read()
def rep(a, b):
    global s
    assert s.count(a) == 1, a
    s = s.replace(a, b)
if mode == "pktvars":
    rep("  - /usr/share/suricata/rules/http2-events.rules\n",
        "  - /usr/share/suricata/rules/http2-events.rules\n  - /extra/pktvars.rules\n")
if mode == "filestore":
    rep("  - /usr/share/suricata/rules/http2-events.rules\n",
        "  - /usr/share/suricata/rules/http2-events.rules\n  - /extra/filestore.rules\n")
    rep("        - flow\n", "        - flow\n        - files\n")
    rep("logging:\n", """  - file-store:
      version: 2
      enabled: yes
      dir: /var/log/suricata/filestore
      force-filestore: no
      stream-depth: 0

logging:
""")
open(path, "w").write(s)
PY

# --- run ----------------------------------------------------------------------
docker network create "$NET" >/dev/null
docker volume create "$VOL" >/dev/null
docker run -d --name h2bench-nginx --network "$NET" \
  -v "$work/html:/usr/share/nginx/html:ro" -v "$work/conf:/etc/nginx/conf.d:ro" "$NGINX_IMAGE" >/dev/null

docker run -d --name h2bench-suricata --network container:h2bench-nginx --cpus "$CPUS" \
  --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_NICE \
  -v "$work/extra:/extra:ro" -v "$REPO/configs/rules:/etc/suricata/rules:ro" -v "$VOL:/var/log/suricata" \
  --entrypoint sh "$IMAGE" \
  -c 'suricata -V > /var/log/suricata/console.txt; exec suricata -c /extra/suricata.yaml -l /var/log/suricata --af-packet=eth0 -k none --set af-packet.0.interface=eth0 --set af-packet.0.threads='"$WORKERS${RING:+ --set af-packet.0.ring-size=$RING}"' -vv >> /var/log/suricata/console.txt 2>&1' >/dev/null

for _ in $(seq 1 120); do
  docker exec h2bench-suricata grep -q "Engine started\|threads created" /var/log/suricata/console.txt 2>/dev/null && break
  sleep 1
done
docker exec h2bench-suricata grep -qi "Engine started\|threads created" /var/log/suricata/console.txt \
  || { docker exec h2bench-suricata cat /var/log/suricata/console.txt >&2; echo "Suricata did not start" >&2; exit 1; }
sleep 3

# CPU of the Suricata container, sampled during the load
(while true; do docker stats --no-stream --format '{{.CPUPerc}}' h2bench-suricata 2>/dev/null; done) > "$work/cpu.txt" &
sampler=$!

# CPU ticks per Suricata thread, to see how evenly the workers are loaded
threads() { docker exec h2bench-suricata sh -c 'cat /proc/[0-9]*/task/*/stat 2>/dev/null' | grep -E '\((W#|Suricata|FM|FR|CW|CS)' || true; }
threads > "$work/threads-before.txt"

# GET over 5 URLs, POST /api; each client holds one connection
get_threads=$(( get_clients < 2 ? get_clients : 2 ))
docker run --rm --network "$NET" -v "$work/load:/load:ro" --entrypoint h2load h2load:local \
  -c "$get_clients" -t "$get_threads" -m "$STREAMS" --rps $(( get_rps / get_clients )) -D "$DURATION" -i /load/get-uris.txt > "$work/h2load-get.txt" 2>&1 &
get_pid=$!
docker run --rm --network "$NET" -v "$work/load:/load:ro" --entrypoint h2load h2load:local \
  -c "$post_clients" -t 1 -m "$STREAMS" --rps $(( post_rps / post_clients )) -D "$DURATION" -d /load/post.json \
  -H 'content-type: application/json' http://h2bench-nginx:8080/api > "$work/h2load-post.txt" 2>&1 &
post_pid=$!
wait "$get_pid" "$post_pid"
threads > "$work/threads-after.txt"
kill "$sampler" 2>/dev/null || true; wait "$sampler" 2>/dev/null || true; sampler=""

# let the next stats interval (10 s) cover the whole run, then stop
sleep 15
docker stop -t 60 h2bench-suricata >/dev/null
rm -rf "$OUT"; mkdir -p "$OUT"
cp "$work"/h2load-*.txt "$work"/threads-*.txt "$work/cpu.txt" "$OUT/"
docker run --rm -v "$VOL:/logs:ro" -v "$HERE:/bench:ro" --entrypoint python3 "$IMAGE" -I /bench/analyze.py /logs > "$OUT/analysis.json"
docker run --rm -v "$VOL:/logs:ro" --entrypoint cat "$IMAGE" /logs/console.txt > "$OUT/console.txt"

python3 "$HERE/summarize.py" "$OUT" "$MODE" "$RATE" "$DURATION" "$WORKERS" "$CONNS"
