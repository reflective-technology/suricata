package main

import (
	"bytes"
	"encoding/json"
	"strconv"
	"time"
)

// Signature ids of the capture rules (h2-body.rules).
const (
	reqSID  = 9990101
	respSID = 9990102
)

type lineKind int

const (
	kindDrop  lineKind = iota // nothing downstream needs it
	kindPass                  // forwarded unchanged
	kindHTTP2                 // an HTTP/2 transaction
	kindAlert                 // an alert of a capture rule
)

// line is one EVE record with only the fields pairing needs.
type line struct {
	kind   lineKind
	raw    []byte
	flow   uint64
	stream uint64
	txID   uint64
	sid    uint64
	ts     string
}

var (
	tagAlert  = []byte(`"event_type":"alert"`)
	tagHTTP   = []byte(`"event_type":"http"`)
	tagEvent  = []byte(`"event_type":"`)
	tagHTTP2  = []byte(`"http2":{`)
	tagFlow   = []byte(`"flow_id":`)
	tagStream = []byte(`"stream_id":`)
	tagTx     = []byte(`"tx_id":`)
	tagSID    = []byte(`"signature_id":`)
	tagTS     = []byte(`"timestamp":"`)
	tagVars   = []byte(`"pktvars":`)
)

// classify reads the few fields pairing needs without decoding the whole record: an
// alert repeats every header, and there are up to two alerts per transaction. Inside a
// JSON string a quote is escaped, so `"name":` cannot match text in a header or a body.
func classify(raw []byte) line {
	l := line{raw: raw}
	switch {
	case bytes.Contains(raw, tagAlert):
		sid, ok := uintAfter(raw, tagSID)
		if !ok || (sid != reqSID && sid != respSID) {
			return l // some other rule's alert
		}
		l.sid = sid
		l.txID, ok = uintAfter(raw, tagTx)
		if !ok {
			return l
		}
		l.ts = stringAfter(raw, tagTS)
		l.kind = kindAlert
	case bytes.Contains(raw, tagHTTP):
		if !bytes.Contains(raw, tagHTTP2) {
			l.kind = kindPass // HTTP/1
			return l
		}
		l.kind = kindHTTP2
	case bytes.Contains(raw, tagEvent):
		return l // stats, flow, ...
	default:
		// Not an EVE record. Forwarded, so that it shows up as a parse failure
		// downstream instead of vanishing here.
		l.kind = kindPass
		return l
	}
	var okFlow, okStream bool
	l.flow, okFlow = uintAfter(raw, tagFlow)
	l.stream, okStream = uintAfter(raw, tagStream)
	if l.ts == "" {
		l.ts = stringAfter(raw, tagTS)
	}
	switch {
	case okFlow && okStream && l.stream == 0:
		l.kind = kindDrop // the connection's SETTINGS / GOAWAY, not a request
	case !okFlow || !okStream:
		if l.kind == kindHTTP2 {
			l.kind = kindPass
		} else {
			l.kind = kindDrop
		}
	}
	return l
}

func uintAfter(raw, tag []byte) (uint64, bool) {
	i := bytes.Index(raw, tag)
	if i < 0 {
		return 0, false
	}
	i += len(tag)
	j := i
	for j < len(raw) && raw[j] >= '0' && raw[j] <= '9' {
		j++
	}
	n, err := strconv.ParseUint(string(raw[i:j]), 10, 64)
	return n, err == nil
}

// eventTime parses an EVE timestamp; the zero time if it is not one.
func eventTime(ts string) time.Time {
	t, err := time.Parse("2006-01-02T15:04:05.999999-0700", ts)
	if err != nil {
		return time.Time{}
	}
	return t
}

func stringAfter(raw, tag []byte) string {
	i := bytes.Index(raw, tag)
	if i < 0 {
		return ""
	}
	i += len(tag)
	j := bytes.IndexByte(raw[i:], '"')
	if j < 0 {
		return ""
	}
	return string(raw[i : i+j])
}

// rawPktvars returns the record's pktvars array, undecoded, or nil.
func rawPktvars(raw []byte) []byte {
	i := bytes.Index(raw, tagVars)
	if i < 0 {
		return nil
	}
	raw = raw[i+len(tagVars):]
	inString := false
	for i := 0; i < len(raw); i++ {
		switch c := raw[i]; {
		case inString && c == '\\':
			i++
		case c == '"':
			inString = !inString
		case !inString && c == ']':
			return raw[:i+1]
		}
	}
	return nil
}

// pktvarsValues decodes a pktvars array and returns the values named name.
func pktvarsValues(b []byte, name string) ([]string, error) {
	var vars []map[string]string
	if err := json.Unmarshal(b, &vars); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(vars))
	for _, v := range vars {
		if s, ok := v[name]; ok {
			out = append(out, s)
		}
	}
	return out, nil
}
