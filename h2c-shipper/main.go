// h2c-shipper joins Suricata's cleartext HTTP/2 (h2c) transactions with the bodies that
// the capture rules leave in alerts, and writes one EVE http event per transaction.
//
//	Suricata -> list suricata-h2 -> h2c-shipper -> list suricata -> Logstash
//
// See README.md.
package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"
)

type valkeyList struct {
	c       *redis.Client
	in, out string
}

func (v valkeyList) Pop(ctx context.Context, n int) ([]string, error) {
	r, err := v.c.LPopCount(ctx, v.in, n).Result()
	if err == redis.Nil {
		return nil, nil
	}
	return r, err
}

func (v valkeyList) Push(ctx context.Context, records [][]byte) error {
	args := make([]any, len(records))
	for i, r := range records {
		args[i] = r
	}
	return v.c.RPush(ctx, v.out, args...).Err()
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	in, out := env("INPUT_KEY", "suricata-h2"), env("OUTPUT_KEY", "suricata")
	if in == out {
		log.Fatal(errSameKey)
	}
	o := options{
		hold:         time.Duration(envFloat("H2C_HOLD_SECS", 2) * float64(time.Second)),
		workers:      max(1, envInt("H2C_WORKERS", 4)),
		batch:        max(1, envInt("H2C_BATCH", 500)),
		earlyRecords: 2000,
		idle:         50 * time.Millisecond,
		retry:        time.Second,
		drain:        5 * time.Second,
		rewriter: rewriter{
			redactHeaders:   envBool("REDACT_SENSITIVE_HEADERS", true),
			redactPasswords: envBool("REDACT_PASSWORDS", true),
		},
	}
	client := redis.NewClient(&redis.Options{
		Addr:     env("VALKEY_ADDR", "127.0.0.1:6379"),
		Password: os.Getenv("VALKEY_PASSWORD"),
		// run retries by itself and counts what went wrong
		MaxRetries: -1,
	})
	defer client.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Printf("h2c-shipper: %s -> %s at %s, hold %s, %d workers", in, out, client.Options().Addr, o.hold, o.workers)

	var c counters
	go report(ctx, client, in, &c)
	run(ctx, valkeyList{client, in, out}, valkeyList{client, in, out}, o, &c)
	logCounters("stopped", -1, &c)
}

func report(ctx context.Context, client *redis.Client, in string, c *counters) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n, err := client.LLen(ctx, in).Result()
			if err != nil {
				n = -1
			}
			logCounters("totals", n, c)
		}
	}
}

func logCounters(what string, waiting int64, c *counters) {
	log.Printf("%s: in=%d out=%d transactions=%d with_request_body=%d with_response_body=%d "+
		"unpaired=%d passed=%d dropped=%d bad=%d read_errors=%d write_retries=%d lost=%d waiting=%d",
		what, c.in.Load(), c.out.Load(), c.transactions.Load(), c.withReq.Load(), c.withResp.Load(),
		c.unpaired.Load(), c.passed.Load(), c.dropped.Load(), c.bad.Load(),
		c.readErrors.Load(), c.writeRetries.Load(), c.lost.Load(), waiting)
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func envInt(name string, def int) int {
	if n, err := strconv.Atoi(env(name, "")); err == nil {
		return n
	}
	return def
}

func envFloat(name string, def float64) float64 {
	if f, err := strconv.ParseFloat(env(name, ""), 64); err == nil && f >= 0 {
		return f
	}
	return def
}

func envBool(name string, def bool) bool {
	switch strings.ToLower(env(name, "")) {
	case "true", "1", "yes":
		return true
	case "false", "0", "no":
		return false
	}
	return def
}
