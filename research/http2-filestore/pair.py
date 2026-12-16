"""Pair EVE fileinfo events with the http event of the same transaction.

HTTP/1: key (flow_id, tx_id). The http event has tx_id at the top level, the
fileinfo event has it as fileinfo.tx_id (it has no top-level tx_id).

HTTP/2: key (flow_id, http.http2.stream_id), present in both event types on
7.0.15 and 8.0.7. tx_id alone does not work for HTTP/2:
- 8.0.7 writes HTTP/2 http events without a top-level tx_id;
- after an HTTP/1.1 Upgrade: h2c, the HTTP/2 transactions are numbered from 0
  again on the same flow, so the 101 response and the first HTTP/2 response
  both have tx_id 0.
When the http event does carry a tx_id (7.0.15), it must equal fileinfo.tx_id;
that is a check, not part of the key.
"""


def stream_id(event):
    return event.get("http", {}).get("http2", {}).get("stream_id")


def is_http2(event):
    return event.get("http", {}).get("version") == "2"


def key(event, tx_id):
    if is_http2(event):
        return (event["flow_id"], "http2 stream_id", stream_id(event))
    return (event["flow_id"], "http1 tx_id", tx_id)


def pair_files(events):
    """Return [(fileinfo_event, http_event or None, problem or None)]."""
    http = {}
    for e in events:
        if e["event_type"] != "http" or not e.get("http", {}).get("url"):
            continue  # HTTP/2 stream 0 (SETTINGS) gives http events without a request
        k = key(e, e.get("tx_id"))
        if k in http:
            raise ValueError("two http events for flow_id %s %s %s" % k)
        http[k] = e
    pairs = []
    for e in events:
        if e["event_type"] != "fileinfo":
            continue
        tx_id = e["fileinfo"].get("tx_id")
        k = key(e, tx_id)
        h = http.get(k)
        if h is None:
            pairs.append((e, None, "no http event for flow_id %s %s %s" % k))
        elif "tx_id" in h and h["tx_id"] != tx_id:
            pairs.append((e, h, "tx_id %s in fileinfo, %s in http" % (tx_id, h["tx_id"])))
        else:
            pairs.append((e, h, None))
    return pairs
