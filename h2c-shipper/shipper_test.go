package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

const ts = "2026-12-27T01:02:03.000001+0000"

func alertLine(sid, flow, stream uint64, values ...string) line {
	name := "reqbody"
	if sid == respSID {
		name = "respbody"
	}
	vars := []map[string]string{}
	for _, v := range values {
		vars = append(vars, map[string]string{name: v})
	}
	// tx ids run two ahead of the stream's index, as in real records
	return classify([]byte(fmt.Sprintf(`{"timestamp":%q,"flow_id":%d,"event_type":"alert","metadata":{"pktvars":%s},`+
		`"tx_id":%d,"alert":{"signature_id":%d},"http":{"http2":{"stream_id":%d}}}`,
		ts, flow, encode(vars), (stream-1)/2+2, sid, stream)))
}

func httpLine(flow, stream uint64) line {
	return classify([]byte(fmt.Sprintf(`{"timestamp":%q,"flow_id":%d,"event_type":"http","src_ip":"10.0.0.1",`+
		`"http":{"url":"/p?a=1","http_method":"POST","status":200,"http2":{"stream_id":%d,"request":{},"response":{}},`+
		`"request_headers":[{"name":":method","value":"POST"},{"name":":authority","value":"app.local:8080"},{"name":"cookie","value":"sid=1"}],`+
		`"response_headers":[{"name":":status","value":"200"},{"name":"content-type","value":"text/html"}]}}`, ts, flow, stream)))
}

func reqBodies(txs []transaction) map[uint64]string {
	m := map[uint64]string{}
	for _, t := range txs {
		if t.hasReq {
			m[classify(t.raw).stream] = t.req
		}
	}
	return m
}

func add(t *testing.T, j *joiner, now time.Time, early bool, lines ...line) {
	t.Helper()
	for _, l := range lines {
		switch l.kind {
		case kindAlert:
			if err := j.addAlert(l, now, early); err != nil {
				t.Fatal(err)
			}
		case kindHTTP2:
			j.addTransaction(l, now)
		default:
			t.Fatalf("unexpected kind %d: %s", l.kind, l.raw)
		}
	}
}

func TestPairsByTransactionInAnyOrder(t *testing.T) {
	lines := []line{
		alertLine(reqSID, 1, 5, "b1", "b3", "b5"), alertLine(reqSID, 1, 3, "b1", "b3", "b5"),
		alertLine(reqSID, 1, 1, "b1", "b3", "b5"), httpLine(1, 1), httpLine(1, 3), httpLine(1, 5),
	}
	for i := int64(0); i < 50; i++ {
		rand.New(rand.NewSource(i)).Shuffle(len(lines), func(a, b int) { lines[a], lines[b] = lines[b], lines[a] })
		j := newJoiner(0)
		now := time.Now()
		add(t, j, now, false, lines...)
		got := reqBodies(j.ready(now, false))
		if got[1] != "b1" || got[3] != "b3" || got[5] != "b5" {
			t.Fatalf("seed %d: %v", i, got)
		}
		if len(j.groups) != 0 || len(j.streams) != 0 {
			t.Fatalf("state left: %d groups, %d streams", len(j.groups), len(j.streams))
		}
	}
}

func TestAlertsCutByPacketAlertMax(t *testing.T) {
	j, now := newJoiner(0), time.Now()
	v := []string{"b1", "b3", "b5", "b7"}
	add(t, j, now, false, alertLine(reqSID, 1, 7, v...), alertLine(reqSID, 1, 5, v...), httpLine(1, 1), httpLine(1, 5), httpLine(1, 7))
	got := reqBodies(j.ready(now, false))
	if len(got) != 2 || got[5] != "b5" || got[7] != "b7" {
		t.Fatal(got)
	}
}

// A process that starts in the middle of a group must not hand out another request's body.
func TestIncompleteGroupAfterStartGivesNoBody(t *testing.T) {
	j, now := newJoiner(0), time.Now()
	add(t, j, now, true, alertLine(reqSID, 1, 1, "b1", "b3"), httpLine(1, 1)) // stream 3's alert was read before
	add(t, j, now, true, alertLine(reqSID, 2, 1, "only"), httpLine(2, 1))
	got := j.ready(now, false)
	if got[0].hasReq || !got[1].hasReq || j.stats.unpaired != 1 {
		t.Fatalf("%+v %+v", got, j.stats)
	}
}

func TestGroupsAreSeparate(t *testing.T) {
	j, now := newJoiner(0), time.Now()
	add(t, j, now, false,
		alertLine(reqSID, 1, 1, "req"), alertLine(respSID, 1, 1, "resp"), alertLine(reqSID, 2, 1, "other flow"),
		// a second packet of flow 1 with the same timestamp
		alertLine(reqSID, 1, 3, "same time"),
		httpLine(1, 1), httpLine(2, 1), httpLine(1, 3))
	got := j.ready(now, false)
	if got[0].req != "req" || got[0].resp != "resp" || got[1].req != "other flow" || got[1].hasResp || got[2].req != "same time" {
		t.Fatalf("%+v", got)
	}
}

func TestHoldAndCleanup(t *testing.T) {
	j, now := newJoiner(2*time.Second), time.Now()
	add(t, j, now, false, httpLine(1, 1))
	if n := len(j.ready(now.Add(time.Second), false)); n != 0 {
		t.Fatal("not held")
	}
	add(t, j, now.Add(time.Second), false, alertLine(reqSID, 1, 1, "late"), alertLine(reqSID, 9, 1, "never claimed"))
	if got := j.ready(now.Add(2*time.Second), false); len(got) != 1 || got[0].req != "late" {
		t.Fatalf("%+v", got)
	}
	j.ready(now.Add(stateTTL+10*time.Second), false)
	if len(j.groups) != 0 || len(j.streams) != 0 {
		t.Fatal("unclaimed state kept")
	}
}

// Working off a backlog must not hold it in memory: the records' own time counts.
func TestHoldFollowsRecordTime(t *testing.T) {
	j, now := newJoiner(2*time.Second), time.Now()
	at := func(stream uint64, ts string) line {
		l := httpLine(1, stream)
		l.ts = ts
		return l
	}
	add(t, j, now, false, at(1, "2026-12-27T01:02:03.000001+0000"), at(3, "2026-12-27T01:02:04.500000+0000"))
	if n := len(j.ready(now, false)); n != 0 {
		t.Fatal("not held")
	}
	add(t, j, now, false, at(5, "2026-12-27T01:02:05.000001+0000"))
	if n := len(j.ready(now, false)); n != 1 {
		t.Fatalf("%d ready, want the first", n)
	}
	// a timestamp far ahead affects only itself
	add(t, j, now, false, at(7, "2027-12-27T01:02:05.000001+0000"))
	j.ready(now, false)
	add(t, j, now, false, at(9, "2026-12-27T01:02:05.100000+0000"))
	if n := len(j.ready(now, false)); n != 0 {
		t.Fatal("not held after a timestamp far ahead")
	}
}

func TestClassify(t *testing.T) {
	for want, raws := range map[lineKind][]string{
		kindDrop: {`{"event_type":"stats"}`, string(httpLine(1, 0).raw),
			`{"event_type":"alert","flow_id":1,"alert":{"signature_id":5}}`},
		kindPass: {`{"event_type":"http","flow_id":1,"http":{"url":"/"}}`, `not json`},
	} {
		for _, raw := range raws {
			if got := classify([]byte(raw)).kind; got != want {
				t.Errorf("%s: %d", raw, got)
			}
		}
	}
	// values that look like the fields
	l := alertLine(reqSID, 1<<53+1, 7, `x "stream_id":9 "tx_id":8 ] \`, "b2")
	if l.flow != 1<<53+1 || l.stream != 7 || l.txID != 5 {
		t.Fatalf("%+v", l)
	}
	v, err := pktvarsValues(rawPktvars(l.raw), "reqbody")
	if err != nil || len(v) != 2 || v[1] != "b2" {
		t.Fatal(v, err)
	}
}

type event struct {
	FlowID json.Number `json:"flow_id"`
	HTTP   struct {
		Hostname string   `json:"hostname"`
		URL      string   `json:"url"`
		Req      *string  `json:"request_body"`
		Resp     *string  `json:"response_body"`
		ReqH     []header `json:"request_headers"`
		RespH    []header `json:"response_headers"`
	} `json:"http"`
}

func decode(t *testing.T, raw []byte) event {
	t.Helper()
	var e event
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	return e
}

func TestRewrite(t *testing.T) {
	r := rewriter{true, true}
	l := httpLine(1<<53+1, 1)
	raw, err := r.rewrite(transaction{raw: l.raw, req: `{"a":"<x>"}`, hasReq: true})
	if err != nil {
		t.Fatal(err)
	}
	e := decode(t, raw)
	if e.FlowID != "9007199254740993" || e.HTTP.Hostname != "app.local" || *e.HTTP.Req != `{"a":"<x>"}` || e.HTTP.Resp != nil {
		t.Fatalf("%s", raw)
	}
	if fmt.Sprint(e.HTTP.ReqH) != "[{Host app.local:8080} {cookie [REDACTED]}]" || fmt.Sprint(e.HTTP.RespH) != "[{content-type text/html}]" {
		t.Fatalf("%s", raw)
	}
	raw, _ = rewriter{}.rewrite(transaction{raw: l.raw})
	if !bytes.Contains(raw, []byte("sid=1")) {
		t.Fatalf("redacted although off: %s", raw)
	}
}

func TestPasswords(t *testing.T) {
	r := rewriter{true, true}
	for in, want := range map[string]string{
		"user=a&Password=x%20y&b=1":      "user=a&Password=[REDACTED]&b=1",
		`{"password": "a\"b", "n":1}`:    `{"password": "[REDACTED]", "n":1}`,
		`{"newPassword":"cut off he`:     `{"newPassword":"[REDACTED]`,
		`{"password":"cut in an escape\`: `{"password":"[REDACTED]`,
		"no secrets, pass":               "no secrets, pass",
	} {
		if got := r.text(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

// --- the whole pipeline, on records written by Suricata 7.0.11

type memory struct {
	sync.Mutex
	in       []string
	out      []string
	failPush int
	failPop  int
}

func (m *memory) Pop(_ context.Context, n int) ([]string, error) {
	m.Lock()
	defer m.Unlock()
	if m.failPop > 0 {
		m.failPop--
		return nil, errors.New("gone")
	}
	n = min(n, len(m.in))
	r := m.in[:n]
	m.in = m.in[n:]
	return r, nil
}

func (m *memory) Push(_ context.Context, records [][]byte) error {
	m.Lock()
	defer m.Unlock()
	if m.failPush > 0 {
		m.failPush--
		return errors.New("OOM")
	}
	for _, r := range records {
		m.out = append(m.out, string(r))
	}
	return nil
}

func records(t testing.TB) []string {
	raw, err := os.ReadFile("testdata/eve-7.0.11.json")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

func testOptions() options {
	return options{hold: 50 * time.Millisecond, workers: 3, batch: 20, idle: time.Millisecond,
		retry: time.Millisecond, drain: time.Second, convert: rewriter{true, true}.rewrite, passOthers: true}
}

func runAll(m *memory, o options) *counters {
	var c counters
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for {
			time.Sleep(5 * time.Millisecond)
			m.Lock()
			n := len(m.in)
			m.Unlock()
			if n == 0 {
				cancel() // stopping delivers what is held
				return
			}
		}
	}()
	run(ctx, m, m, o, &c)
	return &c
}

var multiURL = regexp.MustCompile(`^/(multi-[^/]*)/(\d+)$`)

// Every body of the multi-* cases names the request it belongs to.
func TestRealRecords(t *testing.T) {
	m := &memory{in: records(t), failPush: 3, failPop: 2}
	c := runAll(m, testOptions())
	bodies, multi := 0, 0
	for _, raw := range m.out {
		e := decode(t, []byte(raw))
		if u := multiURL.FindStringSubmatch(e.HTTP.URL); u != nil {
			multi++
			for name, b := range map[string]*string{"REQ": e.HTTP.Req, "RESP": e.HTTP.Resp} {
				if b == nil {
					continue
				}
				bodies++
				if want := fmt.Sprintf("%s-%s-%s", name, u[1], u[2]); *b != want && !strings.HasSuffix(*b, "-"+u[1]+"-"+u[2]) {
					t.Errorf("%s got %q", e.HTTP.URL, *b)
				}
			}
		}
		if strings.Contains(raw, "pktvars") {
			t.Errorf("other requests' bodies left in the event: %s", raw)
		}
		if e.HTTP.URL == "" || e.HTTP.Hostname != "h2.example" {
			t.Errorf("no url or hostname: %s", raw)
		}
	}
	// 53 requests in the multi-* cases; packet-alert-max (15) leaves 5 of the 20 in
	// multi-20 without an alert, in each direction
	if multi != 53 || bodies != 2*(53-5) {
		t.Errorf("%d multi transactions, %d bodies", multi, bodies)
	}
	if c.unpaired.Load() != 0 || c.lost.Load() != 0 || c.bad.Load() != 0 {
		t.Errorf("unpaired %d, lost %d, bad %d", c.unpaired.Load(), c.lost.Load(), c.bad.Load())
	}
}

func TestStopsWhenTheSinkIsAway(t *testing.T) {
	m := &memory{in: records(t), failPush: 1 << 30}
	o := testOptions()
	o.drain = 50 * time.Millisecond
	done := make(chan *counters)
	go func() {
		var c counters
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		run(ctx, m, m, o, &c)
		done <- &c
	}()
	select {
	case c := <-done:
		if c.lost.Load() == 0 || c.out.Load() != 0 {
			t.Fatalf("lost %d, out %d", c.lost.Load(), c.out.Load())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not stop")
	}
}
