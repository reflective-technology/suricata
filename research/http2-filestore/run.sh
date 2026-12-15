#!/usr/bin/env bash
# Generate h2c.pcap, run it through Suricata with file-store v2, and compare
# what was stored with the bodies the server sent.
#
#   ./run.sh                       # default image: cybereyes suricata 7.0.15
#   IMAGE=<image> ./run.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="${IMAGE:-public.ecr.aws/zuin/cybereyes/suricata:7.0.15}"
OUT="${OUT:-$HERE/results}"

rm -rf "$OUT"
mkdir -p "$OUT"
python3 "$HERE/make_h2c_pcap.py" "$OUT"

rules="$(mktemp -d)"
trap 'rm -rf "$rules"' EXIT
cp "$HERE/filestore.rules" "$rules/"

docker rm -f h2-filestore >/dev/null 2>&1 || true
docker run --name h2-filestore \
  -v "$HERE/filestore.yaml:/m.yaml:ro" -v "$rules:/r:ro" -v "$OUT/h2c.pcap:/p.pcap:ro" \
  --entrypoint sh "$IMAGE" \
  -c 'suricata -V > /var/log/suricata/console.txt; suricata -c /m.yaml -l /var/log/suricata -r /p.pcap -k none --runmode single >> /var/log/suricata/console.txt 2>&1; echo "exit=$?" >> /var/log/suricata/console.txt' >/dev/null
docker cp -q h2-filestore:/var/log/suricata "$OUT/suricata"
docker rm h2-filestore >/dev/null

python3 "$HERE/compare.py" "$OUT"
