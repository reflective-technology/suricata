package main

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const postRecord = `{"timestamp":"2026-12-27T01:02:03.500000+0000","flow_id":1,"event_type":"http",` +
	`"src_ip":"10.0.0.1","src_port":51000,"dest_ip":"10.0.0.2","dest_port":8080,"tx_id":1,` +
	`"http":{"hostname":"app.local","url":"/s/page.tar.gz?a=1?b","http_method":"POST","status":200,"length":19,` +
	`"http2":{"stream_id":1,"request":{},"response":{}},` +
	`"request_headers":[{"name":":method","value":"POST"},{"name":":authority","value":"app.local:8080"},` +
	`{"name":"user-agent","value":"ua/1"},{"name":"content-length","value":"11"},{"name":"cookie","value":"sid=1"},` +
	`{"name":"cookie","value":"second"}],` +
	`"response_headers":[{"name":":status","value":"200"},{"name":"content-type","value":"application/json"}]}}`

func TestMessage(t *testing.T) {
	m := messenger{reqMax: 5, respMax: 1024, redact: true, rawCapture: true}
	got, err := m.message(transaction{raw: []byte(postRecord), req: `{"a":"x/y"}`, resp: "{\"ok\":true}\x7f\x01中😀"})
	if err != nil {
		t.Fatal(err)
	}
	// The layout is http_custom.lua's; Logstash parses it.
	want := `time="2026-12-27T01:02:03Z" src="10.0.0.1" dest="10.0.0.2" src_port=51000 dest_port=8080 ` +
		`http_method="POST" version="HTTP/2" uri_path="/s/page.tar.gz" uri_query="a=1?b" file_extension="gz" ` +
		`url_domain="app.local" request_connection="" http_user_agent="ua/1" http_accept="" http_referrer="" ` +
		`x_forwarded_for="" request_content_type="" request_content_length="11" bytes_in=80 status="200" ` +
		`response_content_type="application/json" response_content_length="" authorization="" host="app.local:8080" ` +
		`etag="" last_modified="" server="" http_accept_language="" location="" set_cookie="" cookie="[REDACTED]" ` +
		`x_forwarded_host="" x_powered_by="" bytes_out="51" duration=0 body_bytes_out="19" body_bytes_in="11" ` +
		`x_client_ip="" x_real_ip=""` +
		` request_header="user-agent: ua\/1\r\ncontent-length: 11\r\ncookie: sid=1\r\ncookie: second\r\n\r\n"` +
		` response_header="content-type: application\/json\r\n\r\n"` +
		` request_body="{\"a\":" response_body="{\"ok\":true}\u007f\u0001\u4e2d\ud83d\ude00"`
	if string(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}

	got, _ = messenger{}.message(transaction{raw: []byte(postRecord), req: "x", resp: "y"})
	if !bytes.HasSuffix(got, []byte(`x_client_ip="" x_real_ip=""`)) || !bytes.Contains(got, []byte(`cookie="sid=1"`)) {
		t.Errorf("no raw capture, no redaction: %s", got)
	}
	got, _ = messenger{rawCapture: true}.message(transaction{raw: []byte(postRecord)})
	if !bytes.HasSuffix(got, []byte(`request_body="" response_body=""`)) {
		t.Errorf("no bodies: %s", got)
	}
	if _, err := m.message(transaction{raw: []byte(postRecord[:200])}); err == nil {
		t.Error("a cut record was accepted")
	}
}

// The field names of the Lua script, in its order, taken from the script itself.
func TestMessageHasTheFieldsOfTheLuaScript(t *testing.T) {
	lua, err := os.ReadFile("../configs/http_custom.lua")
	if err != nil {
		t.Skip("built without the sensor's files:", err)
	}
	src := string(lua)
	src = src[strings.Index(src, "function format_message"):]
	src = src[:strings.Index(src, "vars.timestamp")] + src[strings.Index(src, "function format_raw_capture"):]
	src = src[:strings.Index(src, "raw_request_headers, raw_response_headers, request_body, response_body\n")]
	field := regexp.MustCompile(`([a-z_]+)="?(?:%[sd]|HTTP/2)`)
	names := func(s string, re *regexp.Regexp) (out []string) {
		for _, m := range re.FindAllStringSubmatch(s, -1) {
			out = append(out, m[1])
		}
		return out
	}
	got, _ := messenger{rawCapture: true}.message(transaction{raw: []byte(strings.ReplaceAll(postRecord, "=", ""))})
	want := names(src, field)
	if have := names(string(got), regexp.MustCompile(`(?:^| )([a-z_]+)=`)); !slices.Equal(have, want) || len(want) < 30 {
		t.Errorf("got  %v\nwant %v", have, want)
	}
}

func TestFollower(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "h2c-eve-1.json"), filepath.Join(dir, "h2c-eve-2.json")
	write := func(path, s string) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err == nil {
			_, err = f.WriteString(s)
			f.Close()
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	f := newFollower(filepath.Join(dir, "h2c-eve-*.json"))
	f.buf = make([]byte, 4) // lines longer than one read
	pop := func(n int, want ...string) {
		t.Helper()
		got, err := f.Pop(context.Background(), n)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("got %q, %v; want %q", got, err, want)
		}
	}
	pop(9)
	write(a, "line 1\nline 2\n\nli")
	pop(1, "line 1")
	pop(9, "line 2")
	write(a, "ne 3\nlast")
	pop(9, "line 3")
	pop(9)
	if _, err := os.Stat(a); err != nil {
		t.Fatal("deleted the file Suricata is writing:", err)
	}
	write(b, "line 4\n")
	pop(9, "last", "line 4")
	if _, err := os.Stat(a); !os.IsNotExist(err) {
		t.Error("the finished file is still there")
	}
	if _, err := os.Stat(b); err != nil {
		t.Error("the newest file is gone:", err)
	}
}

func TestSyslogSink(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	lines := make(chan string, 100)
	conns := make(chan net.Conn, 10)
	accept := func(l net.Listener) {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			conns <- c
			go func() {
				for s := bufio.NewScanner(c); s.Scan(); {
					lines <- s.Text()
				}
			}()
		}
	}
	go accept(l)
	ctx := context.Background()
	s := &syslogSink{addr: addr, retryDelay: 50 * time.Millisecond}
	s.connectFirst(ctx, 0)
	receive := func(want string) {
		t.Helper()
		select {
		case got := <-lines:
			if !regexp.MustCompile(`^<13>[A-Z][a-z]{2} \d\d \d\d:\d\d:\d\d suricata pcap: ` + want + `$`).MatchString(got) {
				t.Errorf("got %q", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not arrive", want)
		}
	}
	push := func(want error, m ...string) {
		t.Helper()
		var b [][]byte
		for _, x := range m {
			b = append(b, []byte(x))
		}
		if err := s.Push(ctx, b); err != want {
			t.Fatalf("push %q: %v, want %v", m, err, want)
		}
	}
	push(nil, "m1", "m2")
	receive("m1")
	receive("m2")

	// The server closes the connection: the next message goes over a new one.
	(<-conns).Close()
	time.Sleep(100 * time.Millisecond)
	push(nil, "m3")
	receive("m3")

	// The server is away: messages are dropped without waiting, until it is back.
	l.Close()
	(<-conns).Close()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	push(errDropped, "m4")
	push(errDropped, "m5")
	if d := time.Since(start); d > time.Second {
		t.Errorf("waited %s", d)
	}
	if l, err = net.Listen("tcp", addr); err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go accept(l)
	time.Sleep(60 * time.Millisecond)
	push(nil, "m6")
	receive("m6")
}

type droppingSink struct{}

func (droppingSink) Push(context.Context, [][]byte) error { return errDropped }

func TestFilesToMessages(t *testing.T) {
	dir := t.TempDir()
	data, err := os.ReadFile("testdata/eve-7.0.11.json")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, `{"event_type":"http","flow_id":1,"http":{"url":"/http1"}}`+"\nnot json\n"...)
	run1 := func(dst sink) *counters {
		if err := os.WriteFile(filepath.Join(dir, "h2c-eve-1.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		o := testOptions()
		o.convert, o.passOthers = messenger{reqMax: 5120, respMax: 1024, rawCapture: true}.message, false
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		var c counters
		run(ctx, newFollower(filepath.Join(dir, "*.json")), dst, o, &c)
		return &c
	}
	var b bytes.Buffer
	c := run1(printSink{&b})
	if n := strings.Count(b.String(), "\n"); n != 61 || c.out.Load() != 61 || c.passed.Load() != 0 || c.bad.Load() != 0 {
		t.Errorf("%d messages, out %d, passed %d, bad %d", n, c.out.Load(), c.passed.Load(), c.bad.Load())
	}
	if n := strings.Count(b.String(), `response_body=""`); n != 5 {
		t.Errorf("%d messages without a response body, want 5", n)
	}
	if strings.Contains(b.String(), "http1") || strings.Contains(b.String(), "not json") {
		t.Error("a record that is not an HTTP/2 transaction was sent")
	}
	if c = run1(droppingSink{}); c.lost.Load() != 61 || c.out.Load() != 0 {
		t.Errorf("server away: lost %d, out %d", c.lost.Load(), c.out.Load())
	}
}
