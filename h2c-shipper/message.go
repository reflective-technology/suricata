package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// messenger writes a transaction as the key="value" message that http_custom.lua sends for
// HTTP/1, with version="HTTP/2". Values are not quote-escaped, as in the Lua script.
type messenger struct {
	reqMax, respMax int // body characters sent with rawCapture
	redact          bool
	rawCapture      bool
}

type httpEvent struct {
	Timestamp string `json:"timestamp"`
	SrcIP     string `json:"src_ip"`
	DestIP    string `json:"dest_ip"`
	SrcPort   scalar `json:"src_port"`
	DestPort  scalar `json:"dest_port"`
	HTTP      struct {
		Hostname        string   `json:"hostname"`
		URL             string   `json:"url"`
		Method          string   `json:"http_method"`
		Status          scalar   `json:"status"`
		Length          scalar   `json:"length"`
		RequestHeaders  []header `json:"request_headers"`
		ResponseHeaders []header `json:"response_headers"`
	} `json:"http"`
}

// scalar is a JSON number or string as text.
type scalar string

func (s *scalar) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		return json.Unmarshal(b, (*string)(s))
	}
	if string(b) != "null" {
		*s = scalar(b)
	}
	return nil
}

// headerBlock is one direction's headers.
type headerBlock struct {
	first map[string]string // lower-case name -> first value, pseudo-headers included
	size  int               // of the regular headers, as "Name: Value\r\n"
	raw   string            // the regular headers and the empty line
}

func scanHeaders(in []header) headerBlock {
	b := headerBlock{first: make(map[string]string, len(in))}
	var raw strings.Builder
	for _, h := range in {
		name := strings.ToLower(h.Name)
		if _, ok := b.first[name]; !ok {
			b.first[name] = h.Value
		}
		if strings.HasPrefix(h.Name, ":") {
			continue
		}
		b.size += utf8.RuneCountInString(h.Name) + utf8.RuneCountInString(h.Value) + 4
		raw.WriteString(h.Name + ": " + h.Value + "\r\n")
	}
	b.raw = raw.String() + "\r\n"
	return b
}

func (m messenger) message(t transaction) ([]byte, error) {
	var e httpEvent
	if err := json.Unmarshal(t.raw, &e); err != nil {
		return nil, err
	}
	h := e.HTTP
	reqHeaders, respHeaders := scanHeaders(h.RequestHeaders), scanHeaders(h.ResponseHeaders)
	req, resp := reqHeaders.first, respHeaders.first

	path, query, _ := strings.Cut(h.URL, "?")
	ext := ""
	last := path[strings.LastIndexByte(path, '/')+1:]
	if i := strings.LastIndexByte(last, '.'); i >= 0 {
		ext = last[i+1:]
	}
	authority := req[":authority"]

	// Body sizes: the Content-Length header when there is one; otherwise what is known: the
	// response length Suricata logged, the captured start of the request body.
	reqLen, err := strconv.Atoi(strings.TrimSpace(req["content-length"]))
	if err != nil {
		reqLen = utf8.RuneCountInString(t.req)
	}
	respLen, err := strconv.Atoi(strings.TrimSpace(resp["content-length"]))
	if err != nil {
		respLen, _ = strconv.Atoi(string(h.Length))
	}
	secret := func(v string) string {
		if m.redact && v != "" {
			return redacted
		}
		return v
	}

	var b strings.Builder
	b.Grow(1024)
	fmt.Fprintf(&b, `time="%s" src="%s" dest="%s" src_port=%s dest_port=%s `+
		`http_method="%s" version="HTTP/2" uri_path="%s" `+
		`uri_query="%s" file_extension="%s" url_domain="%s" `,
		luaTime(e.Timestamp), e.SrcIP, e.DestIP, e.SrcPort, e.DestPort,
		or(h.Method, req[":method"]), path,
		query, ext, or(h.Hostname, authority))
	fmt.Fprintf(&b, `request_connection="%s" http_user_agent="%s" http_accept="%s" `+
		`http_referrer="%s" x_forwarded_for="%s" request_content_type="%s" `+
		`request_content_length="%s" bytes_in=%d status="%s" `+
		`response_content_type="%s" response_content_length="%s" `,
		req["connection"], req["user-agent"], req["accept"],
		req["referer"], req["x-forwarded-for"], req["content-type"],
		req["content-length"], reqHeaders.size+reqLen, or(string(h.Status), resp[":status"]),
		resp["content-type"], resp["content-length"])
	fmt.Fprintf(&b, `authorization="%s" host="%s" etag="%s" last_modified="%s" server="%s" `+
		`http_accept_language="%s" location="%s" set_cookie="%s" cookie="%s" `+
		`x_forwarded_host="%s" x_powered_by="%s" `+
		`bytes_out="%d" duration=0 `+
		`body_bytes_out="%d" body_bytes_in="%d" `+
		`x_client_ip="%s" x_real_ip="%s"`,
		secret(req["authorization"]), or(req["host"], authority), resp["etag"], resp["last-modified"], resp["server"],
		req["accept-language"], resp["location"], secret(resp["set-cookie"]), secret(req["cookie"]),
		req["x-forwarded-host"], resp["x-powered-by"],
		respHeaders.size+respLen,
		respLen, reqLen,
		req["x-client-ip"], req["x-real-ip"])
	if m.rawCapture {
		for _, f := range [...]struct{ name, value string }{
			{"request_header", reqHeaders.raw},
			{"response_header", respHeaders.raw},
			{"request_body", firstRunes(t.req, m.reqMax)},
			{"response_body", firstRunes(t.resp, m.respMax)},
		} {
			b.WriteString(" " + f.name + "=")
			writeLuaJSON(&b, f.value)
		}
	}
	return []byte(b.String()), nil
}

// luaTime turns "2026-12-27T01:02:03.123456+0000" into "2026-12-27T01:02:03Z", as the Lua
// script does.
func luaTime(ts string) string {
	if len(ts) < 19 {
		return ""
	}
	return ts[:19] + "Z"
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func firstRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for i := range s {
		if n == 0 {
			return s[:i]
		}
		n--
	}
	return s
}

// writeLuaJSON writes s as lua-json encodes a string: ASCII only, "/" escaped too.
func writeLuaJSON(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\' || r == '/':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(b, `\u%04x\u%04x`, hi, lo)
		case r < 0x20 || r > 0x7e:
			fmt.Fprintf(b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
}
