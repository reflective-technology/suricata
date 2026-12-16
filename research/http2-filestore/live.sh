#!/usr/bin/env bash
# Live check: curl talks HTTP/2 to nginx, Suricata sniffs nginx's interface.
#
#   ./live.sh                       # Suricata image: cybereyes 7.0.15
#   IMAGE=<image> ./live.sh
#
# nginx serves cleartext HTTP/2 (h2c, prior knowledge only) on :8080.
# Suricata shares nginx's network namespace and captures eth0 live with
# filestore.yaml and filestore.rules. curl runs four requests:
#   1. --http2-prior-knowledge, 3 MB binary
#   2. --http2-prior-knowledge --compressed, 200 KB text (nginx gzips it)
#   3. --http2-prior-knowledge, two files on one connection
#   4. --http2 (Upgrade: h2c, which nginx ignores, so this one is HTTP/1.1)
# Then it prints the EVE http and fileinfo events, pairs each fileinfo with its
# http event (HTTP/2: flow_id + stream_id, HTTP/1: flow_id + tx_id; pair.py), and checks each stored body against
# the file nginx served for the paired request's URL.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="${IMAGE:-public.ecr.aws/zuin/cybereyes/suricata:7.0.15}"
NGINX_IMAGE="${NGINX_IMAGE:-nginx:alpine}"
CURL_IMAGE="${CURL_IMAGE:-curlimages/curl:latest}"
OUT="${OUT:-$HERE/results-live}"
NET=h2live

work="$(mktemp -d)"
cleanup() {
  docker rm -f h2live-suricata h2live-nginx >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
docker rm -f h2live-suricata h2live-nginx >/dev/null 2>&1 || true
docker network rm "$NET" >/dev/null 2>&1 || true

# content nginx serves
mkdir -p "$work/html" "$work/conf" "$work/rules"
python3 - "$work/html" <<'PY'
import os, random, sys
d = sys.argv[1]
rnd = random.Random(42)
open(os.path.join(d, "big.bin"), "wb").write(bytes(rnd.getrandbits(8) for _ in range(3_000_000)))
words = ["alpha", "bravo", "charlie", "delta", "echo", "<div>", "</div>", "\n"]
text = " ".join(rnd.choice(words) for _ in range(40_000)).encode()[:200_000]
open(os.path.join(d, "page.txt"), "wb").write(text)
open(os.path.join(d, "a.json"), "wb").write(b'{"id":1,"pad":"' + b"x" * 30_000 + b'"}')
open(os.path.join(d, "b.bin"), "wb").write(bytes(rnd.getrandbits(8) for _ in range(90_000)))
PY
chmod -R a+rX "$work/html"

cat > "$work/conf/default.conf" <<'EOF'
server {
    listen 8080;
    http2 on;
    root /usr/share/nginx/html;
    gzip on;
    gzip_types text/plain application/json;
    gzip_min_length 1000;
}
EOF

# filestore.yaml without the generated detect.rules
grep -v -- '- detect.rules' "$HERE/filestore.yaml" > "$work/rules/suricata.yaml"
cp "$HERE/filestore.rules" "$work/rules/"

docker network create "$NET" >/dev/null
docker run -d --name h2live-nginx --network "$NET" \
  -v "$work/html:/usr/share/nginx/html:ro" -v "$work/conf:/etc/nginx/conf.d:ro" \
  "$NGINX_IMAGE" >/dev/null

docker run -d --name h2live-suricata --network container:h2live-nginx \
  --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_NICE \
  -v "$work/rules:/r:ro" --entrypoint sh "$IMAGE" \
  -c 'suricata -V > /var/log/suricata/console.txt; exec suricata -c /r/suricata.yaml -l /var/log/suricata --pcap=eth0 -k none >> /var/log/suricata/console.txt 2>&1' >/dev/null

# wait for the engine
for _ in $(seq 1 60); do
  if docker exec h2live-suricata grep -q "Engine started" /var/log/suricata/console.txt 2>/dev/null; then break; fi
  sleep 1
done
docker exec h2live-suricata grep -q "Engine started" /var/log/suricata/console.txt \
  || { docker exec h2live-suricata cat /var/log/suricata/console.txt; echo "Suricata did not start" >&2; exit 1; }

url=http://h2live-nginx:8080
fmt='%{http_version} %{http_code} %{size_download} %{url_effective}\n'
echo "== curl (http_version status bytes url)"
docker run --rm --network "$NET" "$CURL_IMAGE" -s -o /dev/null -w "$fmt" --http2-prior-knowledge "$url/big.bin"
docker run --rm --network "$NET" "$CURL_IMAGE" -s -o /dev/null -w "$fmt" --http2-prior-knowledge --compressed "$url/page.txt"
docker run --rm --network "$NET" "$CURL_IMAGE" -s -w "$fmt" --http2-prior-knowledge \
  -o /dev/null "$url/a.json" -o /dev/null "$url/b.bin"
docker run --rm --network "$NET" "$CURL_IMAGE" -s -o /dev/null -w "$fmt" --http2 "$url/a.json?upgrade"

# let the last packets reach the engine, then stop it so flows are flushed
sleep 3
docker stop -t 30 h2live-suricata >/dev/null
rm -rf "$OUT"
mkdir -p "$OUT"
docker cp -q h2live-suricata:/var/log/suricata "$OUT/suricata"

python3 - "$OUT/suricata" "$work/html" "$HERE" <<'PY'
import hashlib, json, os, sys
log, html = sys.argv[1], sys.argv[2]
sys.path.insert(0, sys.argv[3])
from pair import pair_files
served = {}
for name in os.listdir(html):
    served["/" + name] = hashlib.sha256(open(os.path.join(html, name), "rb").read()).hexdigest()

print("\n== EVE http events")
events = [json.loads(l) for l in open(os.path.join(log, "eve.json"))]
for e in events:
    if e["event_type"] == "http" and e["http"].get("url"):
        h = e["http"]
        enc = next((x["value"] for x in h.get("response_headers", []) if x["name"].lower() == "content-encoding"), "-")
        print("  version=%-8s stream=%-4s status=%s url=%s content-encoding=%s hostname=%s" % (
            h.get("version", h.get("protocol")), h.get("http2", {}).get("stream_id", "-"),
            h.get("status"), h["url"], enc, h.get("hostname")))

print("\n== EVE fileinfo, paired with its http event (HTTP/2: flow_id + stream_id, HTTP/1: flow_id + tx_id)")
ok = True
for e, h, problem in pair_files(events):
    fi = e["fileinfo"]
    if problem:
        print("  PAIRING: %s" % problem)
        ok = False
        continue
    # the URL comes from the paired http event, not from the fileinfo event
    url = h["http"].get("url", "").split("?")[0]
    path = os.path.join(log, "filestore", fi["sha256"][:2], fi["sha256"])
    if not fi.get("stored"):
        verdict = "not stored (filestore.rules marks HTTP/2 only)"
    elif served.get(url) == fi.get("sha256") and os.path.exists(path):
        verdict = "stored body matches the served file"
    else:
        verdict = "DIFFERS from the served file"
        ok = False
    print("  flow_id=%s tx_id=%s stream=%-4s app_proto=%-5s url=%-10s state=%-6s stored=%-5s size=%-8s %s" % (
        e["flow_id"], fi.get("tx_id"), h["http"].get("http2", {}).get("stream_id", "-"), e.get("app_proto"),
        url, fi.get("state"), fi.get("stored"), fi.get("size"), verdict))

drops = [l.strip() for l in open(os.path.join(log, "console.txt")) if "drop" in l.lower() or "error" in l.lower()]
for l in drops:
    print("  console:", l)
print("\nALL STORED BODIES MATCH" if ok else "\nSOME STORED BODIES DIFFER")
PY
