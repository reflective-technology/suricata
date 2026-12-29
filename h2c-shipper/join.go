package main

import (
	"hash/maphash"
	"time"
)

const (
	stateTTL     = 120 * time.Second // bodies whose transaction never came
	cleanupEvery = 5 * time.Second
)

// transaction is an HTTP/2 http event with its captured bodies.
type transaction struct {
	raw     []byte
	req     string
	resp    string
	hasReq  bool
	hasResp bool
}

type streamKey struct{ flow, stream uint64 }

// groupKey names the alerts one capture rule raised for one packet. EVE has no packet
// number on live traffic, and two packets of a flow can share a timestamp; the hash of
// the values tells those apart.
type groupKey struct {
	flow uint64
	sid  uint64
	ts   string
	vars uint64
}

var hashSeed = maphash.MakeSeed()

// group holds what those alerts share. pktvars belong to the packet, not to the alert:
// when the bodies of several streams complete in one packet, every alert carries all the
// values, in ascending transaction order. An alert's own value is therefore found by its
// rank: the newest transaction owns the last value, the next one the second from the end.
// Ranking by tx_id, once the group is complete, does not depend on the order of the
// records. Alerts cut by packet-alert-max are the oldest ones, so the rank still holds.
// See research/http2-pktvars on research/lua-8.0-port.
type group struct {
	values  []string
	txIDs   []uint64
	claimed int
	seen    time.Time
	partial bool // some alerts may have been read by an earlier process
}

type member struct {
	g    *group
	key  groupKey
	txID uint64
}

type streamBodies struct {
	req, resp member
	seen      time.Time
}

type joinStats struct {
	transactions uint64
	withReq      uint64
	withResp     uint64
	unpaired     uint64 // alerts whose value could not be told; the body is left out
}

// joiner pairs capture alerts with their transactions. A transaction waits hold for alerts
// that come after it, measured in the records' own time: while a backlog is worked off,
// hours of records can pass in seconds, and holding them by the clock would pull the whole
// backlog into memory. On quiet traffic, with no newer record, the clock decides.
//
// Not safe for concurrent use: each
// shard has its own, and a connection always goes to the same shard.
type joiner struct {
	hold        time.Duration
	groups      map[groupKey]*group
	streams     map[streamKey]*streamBodies
	pending     []pendingTx
	latest      time.Time // timestamp of the last record
	nextCleanup time.Time
	stats       joinStats
}

type pendingTx struct {
	key streamKey
	raw []byte
	at  time.Time // when it was read
	ts  time.Time // its own timestamp
}

func (j *joiner) due(p pendingTx, now time.Time) bool {
	return now.Sub(p.at) >= j.hold || (!p.ts.IsZero() && j.latest.Sub(p.ts) >= j.hold)
}

func newJoiner(hold time.Duration) *joiner {
	return &joiner{hold: hold, groups: map[groupKey]*group{}, streams: map[streamKey]*streamBodies{}}
}

// addAlert records one capture alert. early marks records read right after a start, whose
// group may have lost its first alerts to the previous process.
func (j *joiner) addAlert(l line, now time.Time, early bool) error {
	vars := rawPktvars(l.raw)
	gk := groupKey{l.flow, l.sid, l.ts, maphash.Bytes(hashSeed, vars)}
	g := j.groups[gk]
	if g == nil {
		name := "reqbody"
		if l.sid == respSID {
			name = "respbody"
		}
		// Every alert of the packet repeats the values; decode them once.
		values, err := pktvarsValues(vars, name)
		if err != nil {
			return err
		}
		g = &group{values: values, partial: early}
		j.groups[gk] = g
	}
	g.txIDs = append(g.txIDs, l.txID)
	g.seen = now

	sk := streamKey{l.flow, l.stream}
	b := j.streams[sk]
	if b == nil {
		b = &streamBodies{}
		j.streams[sk] = b
	}
	b.seen = now
	m := member{g, gk, l.txID}
	if l.sid == reqSID {
		b.req = m
	} else {
		b.resp = m
	}
	return nil
}

func (j *joiner) addTransaction(l line, now time.Time) {
	ts := eventTime(l.ts)
	if !ts.IsZero() {
		j.latest = ts
	}
	j.pending = append(j.pending, pendingTx{streamKey{l.flow, l.stream}, l.raw, now, ts})
}

// ready returns the transactions whose hold time is over; all of them with flush.
func (j *joiner) ready(now time.Time, flush bool) []transaction {
	n := 0
	for n < len(j.pending) && (flush || j.due(j.pending[n], now)) {
		n++
	}
	var out []transaction
	if n > 0 {
		out = make([]transaction, 0, n)
	}
	for i := 0; i < n; i++ {
		p := j.pending[i]
		j.pending[i] = pendingTx{}
		t := transaction{raw: p.raw}
		if b := j.streams[p.key]; b != nil {
			delete(j.streams, p.key)
			t.req, t.hasReq = j.claim(b.req)
			t.resp, t.hasResp = j.claim(b.resp)
		}
		j.stats.transactions++
		if t.hasReq {
			j.stats.withReq++
		}
		if t.hasResp {
			j.stats.withResp++
		}
		out = append(out, t)
	}
	j.pending = j.pending[n:]
	if len(j.pending) == 0 {
		j.pending = nil
	}
	if now.After(j.nextCleanup) {
		j.nextCleanup = now.Add(cleanupEvery)
		j.cleanup(now)
	}
	return out
}

// claim returns the member's own value.
func (j *joiner) claim(m member) (string, bool) {
	if m.g == nil {
		return "", false
	}
	g := m.g
	g.claimed++
	if g.claimed == len(g.txIDs) {
		delete(j.groups, m.key) // the members keep g alive; nothing else needs it
	}
	newer := 0
	for _, id := range g.txIDs {
		if id > m.txID {
			newer++
		}
	}
	// With alerts possibly missing at the front, a rank is only certain when there is one
	// alert per value. No body is better than another request's body.
	if newer >= len(g.values) || (g.partial && len(g.txIDs) != len(g.values)) {
		j.stats.unpaired++
		return "", false
	}
	return g.values[len(g.values)-1-newer], true
}

func (j *joiner) cleanup(now time.Time) {
	for k, b := range j.streams {
		if now.Sub(b.seen) > stateTTL {
			delete(j.streams, k)
		}
	}
	for k, g := range j.groups {
		if now.Sub(g.seen) > stateTTL {
			delete(j.groups, k)
		}
	}
}
