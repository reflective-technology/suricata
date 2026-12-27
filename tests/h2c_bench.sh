#!/usr/bin/env bash
# CPU cost of the h2c output under load, on a Docker host.
#
#   IMAGE=<sensor image> tests/h2c_bench.sh MODE RATE [DURATION]
#     MODE  off  ENABLE_H2C_LOG unset (production behaviour before h2c)
#           log  ENABLE_H2C_LOG=true: h2c transactions, no body capture
#           raw  ENABLE_H2C_LOG=true ENABLE_RAW_CAPTURE=true: transactions and bodies
#     RATE  total requests per second, 80 % GET over five files, 20 % POST of 2 KB
#   WORKERS=8 (af-packet threads; the config's "auto" would take every host CPU),
#   CPUS=WORKERS+1 (container limit; the shipper shares it), RPS_PER_CONN=100,
#   KEEP_EVE=<file>: debugging, the shipper reads nothing and the EVE is copied there
#
# Appends one row to $OUT/runs.tsv (default ./h2c-bench-out): CPU seconds per second
# of Suricata and of h2c_shipper.py over the load, requests sent, h2c messages
# received by the syslog sink, and how many of them carry a body.
# Needs nginx:alpine, python:3.12-alpine and h2load:local.
set -euo pipefail

MODE="${1:?off|log|raw}"
RATE="${2:?requests per second}"
DURATION="${3:-30}"
IMAGE="${IMAGE:?sensor image}"
WORKERS="${WORKERS:-8}"
CPUS="${CPUS:-$((WORKERS + 1))}"
RPS_PER_CONN="${RPS_PER_CONN:-100}"
OUT="${OUT:-$PWD/h2c-bench-out}"
NET=h2c-bench
get_rps=$((RATE * 8 / 10)); post_rps=$((RATE - get_rps))
get_c=$(((get_rps + RPS_PER_CONN - 1) / RPS_PER_CONN)); post_c=$(((post_rps + RPS_PER_CONN - 1) / RPS_PER_CONN))

case "$MODE" in
  off) envs=() ;;
  log) envs=(-e ENABLE_H2C_LOG=true) ;;
  raw) envs=(-e ENABLE_H2C_LOG=true -e ENABLE_RAW_CAPTURE=true
             -e HTTP_REQUEST_BODY_MAX_SIZE=5120 -e HTTP_RESPONSE_BODY_MAX_SIZE=1024) ;;
  *) echo "unknown mode $MODE" >&2; exit 2 ;;
esac

work=""
cleanup() {
  docker rm -f h2c-bench-suricata h2c-bench-nginx h2c-bench-sink >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  [ -n "$work" ] && rm -rf "$work"
  return 0
}
trap cleanup EXIT
cleanup
work="$(mktemp -d)"; chmod 777 "$work"; mkdir -p "$OUT"

# --- content, as research/http2-body-bench: unique gzip text, random bytes, 2 KB JSON POST
mkdir -p "$work/html/s"
docker run --rm -i -v "$work:/w" python:3.12-alpine python3 - <<'PY'
import json, random
rnd = random.Random(7)
words = ["alpha", "bravo", "charlie", "delta", "echo", "<div>", "</div>", "\n", "{\"id\":"]
def text(n):
    return b"__ID__ " + " ".join(rnd.choice(words) for _ in range(n // 4)).encode()[:n - 7]
for name, n in (("page.html", 8000), ("list.json", 40000), ("app.js", 120000)):
    open("/w/html/s/" + name, "wb").write(text(n))
open("/w/html/s/img.png", "wb").write(bytes(rnd.getrandbits(8) for _ in range(30000)))
open("/w/html/s/tiny.txt", "wb").write(b"ok\n")
body = {"user": "u1", "items": [{"id": i, "note": "n" * 40} for i in range(40)]}
open("/w/post.json", "wb").write(json.dumps(body).encode()[:2048].ljust(2048, b" "))
PY
printf 'http://h2c-bench-nginx:8080/s/%s\n' page.html list.json app.js img.png tiny.txt > "$work/uris.txt"
cat > "$work/nginx.conf" <<'EOF'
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
    location /api { proxy_pass http://127.0.0.1:8081; }
}
server {
    listen 127.0.0.1:8081;
    access_log off;
    location / { default_type application/json; return 200 '{"ok":true,"id":42}'; }
}
EOF
cat > "$work/sink.py" <<'EOF'
# counts in memory, written every 0.5 s (atomically), so the sink keeps up with the shipper
import os, socketserver, threading, time
count = {"all": 0, "h2": 0, "req": 0, "resp": 0}
lock = threading.Lock()
def writer():
    while True:
        with lock:
            text = "%(all)d %(h2)d %(req)d %(resp)d\n" % count
        with open("/out/count.tmp", "w") as f:
            f.write(text)
        os.replace("/out/count.tmp", "/out/count.txt")
        time.sleep(0.5)
class H(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            h2 = b'version="HTTP/2"' in line
            req = h2 and b"request_body=" in line and b'request_body=""' not in line
            resp = h2 and b"response_body=" in line and b'response_body=""' not in line
            with lock:
                count["all"] += 1
                count["h2"] += h2
                count["req"] += req
                count["resp"] += resp
threading.Thread(target=writer, daemon=True).start()
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(("0.0.0.0", 514), H).serve_forever()
EOF
echo "0 0 0 0" > "$work/count.txt"

docker network create "$NET" >/dev/null
docker run -d --name h2c-bench-sink --network "$NET" -v "$work:/out" python:3.12-alpine python3 -u /out/sink.py >/dev/null
docker run -d --name h2c-bench-nginx --network "$NET" -v "$work/html:/usr/share/nginx/html:ro" \
  -v "$work/nginx.conf:/etc/nginx/conf.d/default.conf:ro" nginx:alpine >/dev/null
sink_ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" h2c-bench-sink)
docker run -d --name h2c-bench-suricata --network container:h2c-bench-nginx --cpus "$CPUS" \
  --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_NICE \
  -e SYSLOG_HOST="$sink_ip" "${envs[@]}" ${KEEP_EVE:+-e H2C_EVE_GLOB=/nonexistent} "$IMAGE" -i eth0 --set "af-packet.0.threads=$WORKERS" >/dev/null
for _ in $(seq 1 120); do
  docker logs h2c-bench-suricata 2>&1 | grep -q "threads created\|Engine started" && break
  sleep 1
done
sleep 5

# CPU ticks (utime + stime) of Suricata (pid 1) and of all shipper processes
ticks() {
  docker exec h2c-bench-suricata sh -c '
    s=$(awk "{print \$14+\$15}" /proc/1/stat)
    h=0   # every shipper process: the reader and its workers
    for d in /proc/[0-9]*; do
      grep -qs h2c_shipper "$d/cmdline" && h=$((h + $(awk "{print \$14+\$15}" "$d/stat")))
    done
    echo "$s $h"'
}
hz=$(docker exec h2c-bench-suricata getconf CLK_TCK)
read -r s0 h0 < <(ticks)
t0=$(date +%s.%N)
docker run --rm --network "$NET" -v "$work:/w:ro" --entrypoint h2load h2load:local \
  -c "$get_c" -t 2 -m 10 --rps $((get_rps / get_c)) -D "$DURATION" -i /w/uris.txt > "$work/get.txt" 2>&1 &
gp=$!
docker run --rm --network "$NET" -v "$work:/w:ro" --entrypoint h2load h2load:local \
  -c "$post_c" -t 1 -m 10 --rps $((post_rps / post_c)) -D "$DURATION" -d /w/post.json \
  -H 'content-type: application/json' http://h2c-bench-nginx:8080/api > "$work/post.txt" 2>&1 &
pp=$!
wait "$gp" || true   # h2load exits non-zero when a request failed; counted below
wait "$pp" || true
grep -h "^requests:" "$work/get.txt" "$work/post.txt" >&2 || { cat "$work/get.txt" "$work/post.txt" >&2; exit 1; }
read -r s1 _ < <(ticks)
t1=$(date +%s.%N)
sleep 10   # the shipper's hold time, the last files and the sink's 0.5 s count: its CPU is counted until here,
read -r _ h1 < <(ticks)   # per second of load
sent=$(( $(awk '/^requests:/{print $8}' "$work/get.txt") + $(awk '/^requests:/{print $8}' "$work/post.txt") ))
read -r _ h2 req resp < "$work/count.txt"
if [ -n "${KEEP_EVE:-}" ]; then   # debugging: the shipper did not read; keep the EVE
  docker exec h2c-bench-suricata sh -c 'cat /var/log/suricata/h2c-eve-*.json' > "$KEEP_EVE"
fi
eve_files=$(docker exec h2c-bench-suricata sh -c 'ls /var/log/suricata | grep -c h2c-eve || true')
row=$(awk -v m="$MODE" -v r="$RATE" -v c=$((get_c + post_c)) -v w="$WORKERS" -v d="$DURATION" \
  -v s="$((s1 - s0))" -v h="$((h1 - h0))" -v hz="$hz" -v t0="$t0" -v t1="$t1" \
  -v sent="$sent" -v h2="$h2" -v req="$req" -v resp="$resp" -v ef="$eve_files" 'BEGIN { t = t1 - t0
    printf "%s\t%s\t%s\t%s\t%s\t%.2f\t%.2f\t%d\t%d\t%d\t%d\t%s\n", m, r, c, w, d,
      s / hz / t, h / hz / t, sent, h2, req, resp, ef }')
[ -f "$OUT/runs.tsv" ] || printf 'mode\trate\tconns\tworkers\tduration\tsuricata_cpu\tshipper_cpu\tsent\th2_msgs\twith_req_body\twith_resp_body\teve_files_left\n' > "$OUT/runs.tsv"
echo "$row" >> "$OUT/runs.tsv"
echo "$row"
