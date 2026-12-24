#!/usr/bin/env bash
# Replay out/pktvars.pcap with the two capture rules, alone and with a file.data
# rule, and check the values. Needs Docker; scapy only to build the pcap.
#   IMAGE=<suricata image> ./run.sh        default cybereyes suricata 7.0.15
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
IMAGE="${IMAGE:-public.ecr.aws/zuin/cybereyes/suricata:7.0.15}"
mkdir -p out
[ -s out/pktvars.pcap ] || python3 make_pcap.py out/pktvars.pcap
status=0
for rules in capture capture-filedata; do
  log="out/${IMAGE##*:}-$rules"
  rm -rf "$log"; mkdir -p "$log"
  # tar the logs out: Suricata may drop to a user that cannot write a bind mount
  docker run --rm -i --network none -v "$PWD/../../configs/suricata.yaml:/c.yaml:ro" --entrypoint sh "$IMAGE" -c '
    mkdir -p /tmp/w/log && cd /tmp/w && tar -xf - && chmod -R a+rwX /tmp/w
    suricata -c /c.yaml -S /tmp/w/r.rules -r /tmp/w/p.pcap -l /tmp/w/log -k none --runmode single > console.txt 2>&1 || cat console.txt >&2
    cd log && tar -cf - .' < <(d=$(mktemp -d); cp out/pktvars.pcap "$d/p.pcap"; cp "$rules.rules" "$d/r.rules"; tar -C "$d" -cf - p.pcap r.rules; rm -rf "$d") | tar -C "$log" -xf -
  echo "== $IMAGE, $rules.rules"
  python3 check.py "$log" || status=1
done
exit $status
