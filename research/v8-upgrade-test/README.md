# Upgrade script test on a lab sensor, with a mock Kafka

A run of `scripts/upgrade-to-8.0.7.sh` (branch `feat/v8-upgrade-script`, `08b00c5`) on a
lab VM, with a throwaway single-node Kafka instead of the production cluster.
Tested 2026-12-01.

## Summary

| Test | Result |
|---|---|
| Upgrade from 7.x (pre-flight, switch, health check) | pass |
| EVE → Vector → Kafka, both topics | pass |
| Header and query-string masking | pass (reported) |
| `--rollback` | pass (reported) |
| Kafka down 8 min | **fail: 38 of 150 HTTP events lost for good** |

The configuration has not been changed. The fix proposed below is untested.

## Environment

- Ubuntu VM on PVE, 2 CPUs, sensor IP `10.46.3.133`, capture interface `ens18`
- Before: `public.ecr.aws/zuin/cybereyes/suricata:7.0.15`, container `suricata`
- After: Suricata 8.0.7 + `timberio/vector:0.49.0-debian`, `configs/vector.yaml` from
  `line/v8.0.7` (`message_timeout_ms: 300000`, memory buffers, `when_full: block`,
  end-to-end acknowledgements)
- Test traffic: `curl` over plain HTTP to `http://example.com/` from the sensor, out
  through `ens18`

Mock Kafka (`/opt/kafka-mock/compose.yml`). The advertised listener must be the host IP,
not `localhost`, because Vector runs on the compose bridge network:

```yaml
services:
  kafka:
    image: apache/kafka:3.9.0
    container_name: kafka-test
    ports:
      - "9092:9092"
    environment:
      KAFKA_NODE_ID: 1
      KAFKA_PROCESS_ROLES: broker,controller
      KAFKA_LISTENERS: PLAINTEXT://:9092,CONTROLLER://:9093
      KAFKA_ADVERTISED_LISTENERS: PLAINTEXT://10.46.3.133:9092
      KAFKA_CONTROLLER_LISTENER_NAMES: CONTROLLER
      KAFKA_LISTENER_SECURITY_PROTOCOL_MAP: CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT
      KAFKA_CONTROLLER_QUORUM_VOTERS: 1@localhost:9093
      KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR: 1
      KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR: 1
      KAFKA_TRANSACTION_STATE_LOG_MIN_ISR: 1
```

```bash
sudo ./upgrade-to-8.0.7.sh --kafka-server 10.46.3.133:9092 --sensor-id test-01 --project-id test -y
```

## Results

### Upgrade and data path

- The upgrade finished with Suricata and Vector both running and no restarts. The script
  warned that a 2-CPU host is below the 8.0 sizing (2 capture CPUs plus 1 for Vector).
  Throughput and drop numbers from this VM are therefore not representative.
- The script's Kafka pre-flight check works. The first attempt was refused with
  `kafka :9092 not reachable`, because `--kafka-server "$HOST_IP:9092"` was passed with
  `HOST_IP` unset. Nothing was switched.
- `pcap-body-signal-v1` got `frontier` records every few seconds, with `capture_loss: 0`.
- `lgshlgs` stayed empty until plain-HTTP traffic crossed `ens18`. TLS parsing is off
  in this config, so HTTPS traffic produces no events. Afterwards the EVE file and the
  stats agreed (`http: 6`, `kernel_drops: 0`, no invalid checksums), and `lgshlgs`
  received the events.

A `lgshlgs` record has this shape (EVE line shortened):

```json
{"message":"{\"timestamp\":\"2026-12-01T07:31:54.432456+0000\",\"flow_id\":682847515136717,\"in_iface\":\"ens18\",\"event_type\":\"http\",...,\"http\":{\"hostname\":\"example.com\",\"url\":\"/\",\"http_method\":\"GET\",\"protocol\":\"HTTP/1.1\",\"status\":200,\"length\":587,\"request_headers\":[...],\"response_headers\":[...]},\"host\":\"suricata\"}",
 "raw_body_ruleset_version":"rules-v2","raw_host_ip":"10.46.3.133","raw_host_name":"test-01",
 "raw_resp_body_ruleset_version":"rules-v2","raw_sensor_id":"test-01","tags":["pcap_eve"]}
```

`raw_host_name` holds the sensor ID, not the host name. `configs/vector.yaml` sets it that way.

### Masking and rollback

- Masking was reported as passing. The output was not recorded. The test request was:

  ```bash
  curl -s -o /dev/null -H 'Cookie: sid=abc123' -H 'Authorization: Bearer xyz' -H 'X-Api-Key: k1' 'http://example.com/login?token=secret&a=1'
  ```

  Expected in `lgshlgs`: header values replaced by `[REDACTED:<length>]`,
  `token=[REDACTED]`, and no clear-text `sid=abc123` or `Bearer xyz`.
- `--rollback` was reported as passing. Details were not recorded.

### Kafka down for 8 minutes

Method: one uniquely numbered request every 5 s, 150 in all (about 12.5 min). Kafka
was stopped about 60 s in and started 480 s later. After the catch-up, the request
numbers found in EVE were compared with those found in `lgshlgs`.

```bash
RUN=o8; for i in $(seq 1 150); do curl -s -o /dev/null "http://example.com/$RUN/$i"; sleep 5; done
```

```bash
sleep 60; docker stop kafka-test; sleep 480; docker start kafka-test
```

```bash
docker exec suricata sh -c 'cat /var/log/suricata/eve-*.json' | grep '"event_type":"http"' | grep -oE "/$RUN/[0-9]+" | sort -u | wc -l
```

```bash
docker exec kafka-test /opt/kafka/bin/kafka-console-consumer.sh --bootstrap-server localhost:9092 --topic lgshlgs --from-beginning --timeout-ms 20000 2>/dev/null | grep -oE "/$RUN/[0-9]+" > /tmp/$RUN.kafka
```

| | count |
|---|---|
| requests sent | 150 |
| in EVE | 150 |
| in Kafka, total | 112 |
| in Kafka, unique | 112 |
| missing | 38: `/o8/14` to `/o8/51` |
| Vector restarts | 0 |

How the loss happened:

- Kafka stopped at about request 13 and was back after about request 108. Requests 52–108
  were made during the outage and were still delivered.
- The lost range stops where an event would have waited 300 s (`message_timeout_ms`) by
  the time Kafka came back. Events 14–51 expired in librdkafka's queue. Later events had
  not yet expired and went out when Kafka returned.
- Vector did not re-read the expired events from the EVE files, although end-to-end
  acknowledgements are enabled. The read position moved past them, so they are not
  re-sent. They exist only in the EVE files, which are deleted an hour after being read.
- No duplicates appeared.

Conclusion: with the current `vector.yaml`, a Kafka outage longer than 5 minutes loses
the HTTP events from the outage's first minutes. Only `lgshlgs` was counted. The
`pcap-body-signal-v1` sink has the same timeout, so alert, flow and frontier records
probably expire the same way.

## Proposed fix (not applied, not tested)

On both Kafka sinks in `configs/vector.yaml`:

```yaml
    message_timeout_ms: 0          # never expire; same choice as syslog-ng in #69
    librdkafka_options:
      queue.buffering.max.kbytes: "65536"   # cap librdkafka's own queue at 64 MB
```

- `message_timeout_ms: 0` means events never expire. They wait in the queue until Kafka is back.
- Cap librdkafka's own queue as well. Its default is about 1 GB, which equals Vector's
  `mem_limit`. With the cap, a full queue blocks the sink buffer (`when_full: block`).
  Vector then stops reading, and the backlog stays in the EVE files.
- Remaining cost: EVE files are not removed until they have been read, so a long outage
  fills the sensor's disk.

## Not yet tested

- The 8-minute test again, after the fix
- A 2-minute outage as a control (under the timeout)
- A long outage (for example 20 min), watching Vector's memory and the EVE files' disk use
- Loss on `pcap-body-signal-v1`
- Downstream: `lgshlgs` now carries EVE JSON instead of the 7.x key=value line, so its
  consumer must change. Field mapping: `uri_path`/`uri_query` come from `http.url`.
  Individual headers come from `request_headers`/`response_headers`. `bytes_in`,
  `bytes_out` and `duration` are no longer precomputed (`duration` needs the `flow` record).
