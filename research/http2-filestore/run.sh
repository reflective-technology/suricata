#!/usr/bin/env bash
# Generate h2c.pcap, run it through Suricata with file-store v2, and compare
# what was stored with the bodies the server sent.
#
#   ./run.sh                       # default image: cybereyes suricata 7.0.15
#   IMAGE=<image> ./run.sh
#   DETECT_ONLY=1 ./run.sh         # no file-store, no files output, detection rules only
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="${IMAGE:-public.ecr.aws/zuin/cybereyes/suricata:7.0.15}"
OUT="${OUT:-$HERE/results}"
DETECT_ONLY="${DETECT_ONLY:-0}"

rm -rf "$OUT"
mkdir -p "$OUT"
python3 "$HERE/make_h2c_pcap.py" "$OUT"

rules="$(mktemp -d)"
trap 'rm -rf "$rules"' EXIT
cp "$HERE/filestore.rules" "$OUT/detect.rules" "$rules/"
config="$rules/suricata.yaml"
if [ "$DETECT_ONLY" = 1 ]; then
  # drop the files output, the file-store output and filestore.rules
  python3 - "$HERE/filestore.yaml" "$config" <<'PY'
import sys
lines = open(sys.argv[1]).read().split("\n")
out, skip = [], None
for line in lines:
    indent = len(line) - len(line.lstrip())
    if skip is not None and line.strip() and indent <= skip:
        skip = None
    if skip is None and line.strip() in ("- files:", "- file-store:"):
        skip = indent
        continue
    if skip is None and line.strip() != "- filestore.rules":
        out.append(line)
open(sys.argv[2], "w").write("\n".join(out))
PY
else
  cp "$HERE/filestore.yaml" "$config"
fi

docker rm -f h2-filestore >/dev/null 2>&1 || true
docker run --name h2-filestore \
  -v "$rules:/r:ro" -v "$OUT/h2c.pcap:/p.pcap:ro" \
  --entrypoint sh "$IMAGE" \
  -c 'suricata -V > /var/log/suricata/console.txt; suricata -c /r/suricata.yaml -l /var/log/suricata -r /p.pcap -k none --runmode single >> /var/log/suricata/console.txt 2>&1; echo "exit=$?" >> /var/log/suricata/console.txt' >/dev/null
docker cp -q h2-filestore:/var/log/suricata "$OUT/suricata"
docker rm h2-filestore >/dev/null

python3 "$HERE/compare.py" "$OUT" "$DETECT_ONLY"
