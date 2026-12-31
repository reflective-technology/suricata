# suricata

A containerized [Suricata 7.0](https://suricata.io/) that forwards HTTP traffic details to a remote Syslog server in real time via a Lua script.

## Features

- Captures traffic directly on the host network interface using `network_mode: host`
- Parses HTTP requests and responses with a Lua script (`http_custom.lua`) and forwards structured messages over TCP Syslog
- Configurable Syslog target, TCP retry behavior, and HTTP body size limit
- Only HTTP / HTTP2 application-layer parsing is enabled, keeping resource usage minimal

## Getting Started

### Using docker-compose

1. Copy the example configuration:

   ```bash
   cp example/docker-compose.yml docker-compose.yml
   ```

2. **Set the network interface to listen on:**

   Edit `docker-compose.yml` and replace `eth0` in the `command` field with the name of the actual interface on your host.
   To list available interfaces, run:

   ```bash
   ip link show
   # or
   ifconfig
   ```

   ```yaml
   command: [ "-i eth0" ]   # replace eth0 with your interface name, e.g. ens3, enp0s3, bond0
   ```

   To listen on multiple interfaces, repeat the `-i` flag:

   ```yaml
   command: [ "-i eth0 -i eth1" ]
   ```

3. Adjust the environment variables as needed (see below), then start the container:

   ```bash
   docker compose up -d
   ```

### Environment Variables

| Variable                     | Default     | Description                                                                 |
|------------------------------|-------------|-------------------------------------------------------------------------------|
| `SYSLOG_HOST`                | `127.0.0.1` | Syslog server IP address                                                    |
| `SYSLOG_PORT`                | `514`       | Syslog server TCP port                                                      |
| `HTTP_BODY_MAX_SIZE`         | `1024`      | Maximum number of bytes captured from the HTTP body                        |
| `TCP_MAX_RETRIES`            | `10`        | Maximum TCP reconnect attempts on connection failure                        |
| `TCP_RETRY_DELAY`            | `10`        | Seconds to wait between reconnect attempts                                  |
| `REDACT_SENSITIVE_HEADERS`   | `true`      | Redact `Authorization`/`Cookie`/`Set-Cookie` to `[REDACTED]` when present   |
| `ENABLE_RAW_CAPTURE`         | `false`     | Ship raw `request_header`/`response_header`/`request_body`/`response_body` |
| `ENABLE_H2C_LOG`             | `false`     | Also ship cleartext HTTP/2 (h2c) transactions, see [HTTP/2 (h2c)](#http2-h2c) |
| `HTTP_REQUEST_BODY_MAX_SIZE` | `HTTP_BODY_MAX_SIZE` | h2c only: bytes of the request body to capture (at most 65535)     |
| `HTTP_RESPONSE_BODY_MAX_SIZE`| `HTTP_BODY_MAX_SIZE` | h2c only: bytes of the response body to capture (at most 65535)    |
| `H2C_HOLD_SECS`              | `2`         | h2c only: seconds a transaction waits for its body captures before it is sent |
| `H2C_WORKERS`                | `4`         | h2c only: shipper workers (connections are split between them) |

See [Migrating from older versions](#migrating-from-older-versions) if you're upgrading an existing deployment.

### Full docker-compose.yml Example

```yaml
services:
  suricata:
    image: ghcr.io/reflective-technology/suricata:latest
    container_name: suricata
    network_mode: host
    cap_add:
      - NET_RAW
      - NET_ADMIN
      - SYS_NICE
    environment:
      - SYSLOG_HOST=192.168.1.100   # change to your Syslog server address
      - SYSLOG_PORT=514
      - HTTP_BODY_MAX_SIZE=1024
      - TCP_MAX_RETRIES=10
      - TCP_RETRY_DELAY=10
      - REDACT_SENSITIVE_HEADERS=true
      - ENABLE_RAW_CAPTURE=false
      - ENABLE_H2C_LOG=false
    command: [ "-i ens3" ]          # change to your network interface name
    restart: unless-stopped
```

### HTTP/2 (h2c)

`http_custom.lua` only sees HTTP/1: on Suricata 7.x the Lua transaction logger is HTTP/1
only, so cleartext HTTP/2 transactions are not shipped at all. With `ENABLE_H2C_LOG=true`
(a `suricata.yaml` of your own needs the h2c `eve-log`, the rule file and the `depth: 0` of
[configs/suricata.yaml](configs/suricata.yaml); the `eve-log` must be the second output):

- Suricata writes HTTP/2 transactions (and, with `ENABLE_RAW_CAPTURE=true`, alerts of the
  body-capture rules that `entrypoint.sh` generates into `/etc/suricata/rules/h2c.rules`) to
  `/var/log/suricata/h2c-eve-*.json`, a new file every minute;
- `h2c-shipper syslog` ([h2c-shipper](h2c-shipper/README.md)) follows those files, joins each
  transaction with its bodies on `flow_id` + HTTP/2 stream id, sends the same syslog message
  as the Lua script with `version="HTTP/2"`, and deletes each file once it has read it. Each
  connection stays on one of its `H2C_WORKERS` workers. While the syslog server is away,
  messages are dropped, as the Lua script does.

Load test (`tests/h2c_bench.sh`: 80 % GET of five files, 20 % 2 KB POST; 8 Suricata
workers; a shared server, Docker veth) with `ENABLE_RAW_CAPTURE=true`: every
transaction and body was shipped at 5000 requests/s over 50 connections and over
5 connections. Suricata used about 1.5 CPUs (0.7 with h2c off) and the shipper about 0.8
(0.4 at 2500 requests/s).
With few busy connections the EVE files grow to about 37 MB/s at 5000 requests/s,
because every capture alert of a packet repeats the bodies of all its streams.

Differences from the HTTP/1 messages:

- **Body bytes outside printable ASCII become `.`** (Suricata's pcre capture, pktvars);
  CR and LF are kept. UTF-8 text such as Chinese cannot be recovered.
- `host` is the `:authority` pseudo-header when there is no `Host` header; header sizes
  in `bytes_in` / `bytes_out` leave out the pseudo-headers.
- `body_bytes_in` / `body_bytes_out` are the `Content-Length` headers; without one, the
  length Suricata logged for responses and the captured prefix for requests.
- `duration` is always `0`.
- After a lost packet (a TCP gap) Suricata stops parsing that HTTP/2 connection, so its
  later transactions are not logged.

`tests/h2c_e2e.sh` checks it end to end on a Docker host (nginx, curl, h2load and a syslog
sink): `IMAGE=<image> tests/h2c_e2e.sh`.

### Migrating from older versions

- **`BODY_MAX_SIZE` is renamed to `HTTP_BODY_MAX_SIZE`** (the old name was too generic). Update your compose file; the old name is no longer read, and the default also changed from `4096` to `1024`.
- **`Authorization`, `Cookie`, and `Set-Cookie` are now redacted to `[REDACTED]` by default.** Set `REDACT_SENSITIVE_HEADERS=false` if your pipeline needs the raw values.
- **Raw `request_header`/`response_header`/`request_body`/`response_body` capture is now off by default**, and the fields are omitted entirely (not sent as empty strings) when off. Set `ENABLE_RAW_CAPTURE=true` if your pipeline depends on this data.

## Container Image

```
ghcr.io/reflective-technology/suricata:latest
```

Built on top of `jasonish/suricata`.

## Building the Image

```bash
docker build --target prod -t suricata .
```

## Testing

Tests run Suricata against offline PCAP files and verify the output matches expectations:

```bash
docker build --target dev -t suricata-dev .
docker run --rm suricata-dev bash test.sh
```

## License

See [LICENSE.md](LICENSE.md).
