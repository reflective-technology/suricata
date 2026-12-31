package main

import (
	"context"
	"errors"
	"log"
	"sync"
	"sync/atomic"
	"time"
)

// source hands out EVE records, oldest first. An empty result means none are waiting.
type source interface {
	Pop(ctx context.Context, n int) ([]string, error)
}

// sink takes finished records. When it returns an error the same batch is sent again,
// except after errDropped.
type sink interface {
	Push(ctx context.Context, records [][]byte) error
}

type options struct {
	hold         time.Duration
	workers      int
	batch        int
	earlyRecords int           // records after a start whose alert groups may be incomplete
	idle         time.Duration // wait when the source is empty
	retry        time.Duration // wait after an error
	drain        time.Duration // time to deliver what is held when stopping
	convert      func(transaction) ([]byte, error)
	passOthers   bool // forward records that are not HTTP/2 transactions
}

type counters struct {
	in, out, passed, dropped, bad      atomic.Uint64
	transactions, withReq, withResp    atomic.Uint64
	unpaired, readErrors, writeRetries atomic.Uint64
	lost                               atomic.Uint64
}

type job struct {
	lines []line
	early bool
}

// run moves records from src to dst until ctx ends, then delivers what it still holds.
//
//	reader -> shard (by flow_id) x workers -> convert x workers -> writer
//
// A connection has one shard, so the costly part, converting the JSON, is done after it.
//
// Channels are short: when dst is away the writer retries, the shards block and the
// reader stops, so records wait in src rather than in this process.
func run(ctx context.Context, src source, dst sink, o options, c *counters) {
	shards := make([]chan job, o.workers)
	joined := make(chan []transaction, o.workers)
	out := make(chan [][]byte, o.workers)
	var wg, rw sync.WaitGroup
	for i := range shards {
		shards[i] = make(chan job, 2)
		wg.Add(1)
		go func(in <-chan job) {
			defer wg.Done()
			shard(in, joined, out, o, c)
		}(shards[i])
		rw.Add(1)
		go func() {
			defer rw.Done()
			convertAll(joined, out, o, c)
		}()
	}
	written := make(chan struct{})
	go func() {
		defer close(written)
		write(ctx, out, dst, o, c)
	}()

	read(ctx, src, shards, o, c)
	for _, s := range shards {
		close(s)
	}
	wg.Wait()
	close(joined)
	rw.Wait()
	close(out)
	<-written
}

func read(ctx context.Context, src source, shards []chan job, o options, c *counters) {
	early := o.earlyRecords
	for ctx.Err() == nil {
		records, err := src.Pop(ctx, o.batch)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if n := c.readErrors.Add(1); n == 1 || n%60 == 0 {
				log.Printf("read failed (%d so far): %v", n, err)
			}
			// The reply, and records with it, may have been lost.
			early = o.earlyRecords
			sleep(ctx, o.retry)
			continue
		}
		if len(records) == 0 {
			sleep(ctx, o.idle)
			continue
		}
		c.in.Add(uint64(len(records)))
		jobs := make([]job, len(shards))
		for _, r := range records {
			l := classify([]byte(r))
			if l.kind == kindDrop {
				c.dropped.Add(1)
				continue
			}
			k := l.flow % uint64(len(shards))
			jobs[k].lines = append(jobs[k].lines, l)
		}
		for i, j := range jobs {
			if len(j.lines) > 0 {
				j.early = early > 0
				shards[i] <- j
			}
		}
		early -= len(records)
		if len(records) < o.batch {
			sleep(ctx, o.idle) // caught up: let a batch gather
		}
	}
}

func convertAll(in <-chan []transaction, out chan<- [][]byte, o options, c *counters) {
	for txs := range in {
		batch := make([][]byte, 0, len(txs))
		for _, t := range txs {
			r, err := o.convert(t)
			if err != nil {
				// Not forwarded: its secrets and other requests' bodies are still in it.
				if n := c.bad.Add(1); n == 1 || n%1000 == 0 {
					log.Printf("dropped an HTTP/2 record that cannot be converted (%d so far): %v", n, err)
				}
				continue
			}
			batch = append(batch, r)
		}
		out <- batch
	}
}

func shard(in <-chan job, joined chan<- []transaction, out chan<- [][]byte, o options, c *counters) {
	j := newJoiner(o.hold)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	var last joinStats
	emit := func(flush bool) {
		if txs := j.ready(time.Now(), flush); len(txs) > 0 {
			joined <- txs
		}
		s := j.stats
		c.transactions.Add(s.transactions - last.transactions)
		c.withReq.Add(s.withReq - last.withReq)
		c.withResp.Add(s.withResp - last.withResp)
		c.unpaired.Add(s.unpaired - last.unpaired)
		last = s
	}
	for {
		select {
		case w, ok := <-in:
			if !ok {
				emit(true)
				return
			}
			now := time.Now()
			var pass [][]byte
			for _, l := range w.lines {
				switch l.kind {
				case kindPass:
					if !o.passOthers {
						c.dropped.Add(1)
						continue
					}
					c.passed.Add(1)
					pass = append(pass, l.raw)
				case kindHTTP2:
					j.addTransaction(l, now)
				case kindAlert:
					if err := j.addAlert(l, now, w.early); err != nil {
						c.bad.Add(1)
					}
				}
			}
			if len(pass) > 0 {
				out <- pass
			}
			emit(false)
		case <-tick.C:
			// After a wait for dst, queued records come before the hold times that
			// ran out meanwhile: they may hold the missing bodies.
			if len(in) == 0 {
				emit(false)
			}
		}
	}
}

func write(ctx context.Context, out <-chan [][]byte, dst sink, o options, c *counters) {
	// After ctx ends the writes go on, for at most o.drain.
	wctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(o.drain, cancel) })
	defer stop()
	for batch := range out {
		for len(batch) > 0 {
			n := min(len(batch), o.batch)
			err := dst.Push(wctx, batch[:n])
			if err == nil {
				c.out.Add(uint64(n))
				batch = batch[n:]
				continue
			}
			if errors.Is(err, errDropped) {
				c.lost.Add(uint64(n))
				batch = batch[n:]
				continue
			}
			if wctx.Err() != nil {
				c.lost.Add(uint64(len(batch)))
				break
			}
			if n := c.writeRetries.Add(1); n == 1 || n%60 == 0 {
				log.Printf("write failed, holding the records and retrying (%d so far): %v", n, err)
			}
			sleep(wctx, o.retry)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

var errDropped = errors.New("the server is away: records dropped")

var errSameKey = errors.New("INPUT_KEY and OUTPUT_KEY are the same list: the shipper would read its own output")
