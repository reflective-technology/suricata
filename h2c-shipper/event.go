package main

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

const redacted = "[REDACTED]"

type header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type rewriter struct {
	redactHeaders   bool
	redactPasswords bool
}

// rewrite turns an HTTP/2 http event into one that the HTTP/1.1 consumers understand:
//   - http.request_body / http.response_body: the captured bodies (absent without one);
//   - http.hostname and a Host header from :authority, which HTTP/2 uses instead;
//   - no pseudo-headers (":method", ...), which would be counted as header bytes;
//   - no metadata.pktvars: Suricata adds the packet's captures to this event too, that is
//     the bodies of every request in the packet;
//   - secrets replaced.
//
// All other fields are copied as they are, numbers included (a flow_id does not fit a
// float64).
func (r rewriter) rewrite(t transaction) ([]byte, error) {
	var ev, h map[string]json.RawMessage
	if err := json.Unmarshal(t.raw, &ev); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(ev["http"], &h); err != nil {
		return nil, err
	}

	authority, hasHost := "", false
	if raw, ok := h["request_headers"]; ok {
		var in []header
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		out := make([]header, 0, len(in))
		for _, x := range in {
			if strings.HasPrefix(x.Name, ":") {
				if x.Name == ":authority" && authority == "" {
					authority = x.Value
				}
				continue
			}
			hasHost = hasHost || strings.EqualFold(x.Name, "host")
			out = append(out, r.header(x))
		}
		if authority != "" && !hasHost {
			out = append([]header{{"Host", authority}}, out...)
		}
		h["request_headers"] = encode(out)
	}
	if raw, ok := h["response_headers"]; ok {
		var in []header
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		out := make([]header, 0, len(in))
		for _, x := range in {
			if !strings.HasPrefix(x.Name, ":") {
				out = append(out, r.header(x))
			}
		}
		h["response_headers"] = encode(out)
	}
	if _, ok := h["hostname"]; !ok && authority != "" {
		h["hostname"] = encode(hostOnly(authority))
	}
	if raw, ok := h["url"]; ok && r.redactPasswords {
		var url string
		if err := json.Unmarshal(raw, &url); err == nil {
			h["url"] = encode(r.text(url))
		}
	}
	if t.hasReq {
		h["request_body"] = encode(r.text(t.req))
	}
	if t.hasResp {
		h["response_body"] = encode(r.text(t.resp))
	}
	ev["http"] = encode(h)
	if raw, ok := ev["metadata"]; ok {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, err
		}
		delete(m, "pktvars")
		if len(m) == 0 {
			delete(ev, "metadata")
		} else {
			ev["metadata"] = encode(m)
		}
	}
	return encode(ev), nil
}

func (r rewriter) header(x header) header {
	if r.redactHeaders && x.Value != "" {
		switch strings.ToLower(x.Name) {
		case "authorization", "proxy-authorization", "cookie", "set-cookie":
			x.Value = redacted
		}
	}
	return x
}

var (
	// "password=..." in a query or a form body, as 214_pcap_filter.conf masks it.
	formPassword = regexp.MustCompile(`(?i)(password=)[^&\s]*`)
	// "password": "..." in JSON; the closing quote may have been cut off.
	jsonPassword = regexp.MustCompile(`(?i)(password"\s*:\s*")(?:\\.|[^"\\])*\\?`)
)

func (r rewriter) text(s string) string {
	if !r.redactPasswords || !containsPassword(s) {
		return s
	}
	s = formPassword.ReplaceAllString(s, "${1}"+redacted)
	return jsonPassword.ReplaceAllString(s, "${1}"+redacted)
}

// containsPassword keeps the regular expressions away from most bodies.
func containsPassword(s string) bool {
	const word = "password"
	for i := 0; i+len(word) <= len(s); i++ {
		if s[i]|0x20 == 'p' && strings.EqualFold(s[i:i+len(word)], word) {
			return true
		}
	}
	return false
}

// hostOnly drops the port, as Suricata does for the hostname of an HTTP/1.1 request.
func hostOnly(authority string) string {
	i := strings.LastIndexByte(authority, ':')
	if i < 0 || strings.IndexByte(authority[i:], ']') >= 0 {
		return authority
	}
	return authority[:i]
}

// encode is json.Marshal without the HTML escaping. The types used here cannot fail.
func encode(v any) json.RawMessage {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		panic(err)
	}
	return bytes.TrimRight(b.Bytes(), "\n")
}
