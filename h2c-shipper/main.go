// h2c-shipper joins Suricata's cleartext HTTP/2 (h2c) transactions with the bodies that
// the capture rules leave in alerts.
//
//	h2c-shipper          Suricata -> list suricata-h2 -> EVE http events -> list suricata -> Logstash
//	h2c-shipper syslog   Suricata -> EVE files -> messages of http_custom.lua -> syslog
//
// See README.md.
package main

import (
	"context"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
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
	log.SetPrefix("h2c-shipper: ")
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	switch args := os.Args[1:]; {
	case len(args) == 0:
		valkeyMode(ctx)
	case len(args) == 1 && args[0] == "syslog":
		syslogMode(ctx)
	default:
		log.Fatalf("unknown arguments %q; usage: h2c-shipper [syslog]", args)
	}
}

// commonOptions are the settings both modes share.
func commonOptions() options {
	return options{
		hold:    time.Duration(envFloat("H2C_HOLD_SECS", 2) * float64(time.Second)),
		workers: max(1, envInt("H2C_WORKERS", 4)),
		batch:   max(1, envInt("H2C_BATCH", 500)),
		idle:    50 * time.Millisecond,
		retry:   time.Second,
		drain:   5 * time.Second,
	}
}

func valkeyMode(ctx context.Context) {
	in, out := env("INPUT_KEY", "suricata-h2"), env("OUTPUT_KEY", "suricata")
	if in == out {
		log.Fatal(errSameKey)
	}
	o := commonOptions()
	o.earlyRecords = 2000
	o.passOthers = true
	o.convert = rewriter{
		redactHeaders:   envBool("REDACT_SENSITIVE_HEADERS", true),
		redactPasswords: envBool("REDACT_PASSWORDS", true),
	}.rewrite
	client := redis.NewClient(&redis.Options{
		Addr:     env("VALKEY_ADDR", "127.0.0.1:6379"),
		Password: os.Getenv("VALKEY_PASSWORD"),
		// run retries by itself and counts what went wrong
		MaxRetries: -1,
	})
	defer client.Close()
	log.Printf("%s -> %s at %s, hold %s, %d workers", in, out, client.Options().Addr, o.hold, o.workers)
	ship(ctx, valkeyList{client, in, out}, valkeyList{client, in, out}, o, func() int64 {
		n, err := client.LLen(ctx, in).Result()
		if err != nil {
			return -1
		}
		return n
	})
}

// syslogMode runs inside the sensor image, started by entrypoint.sh: it follows the EVE
// files and sends the messages of http_custom.lua, with the same settings.
func syslogMode(ctx context.Context) {
	bodyMax := envInt("HTTP_BODY_MAX_SIZE", 1024)
	o := commonOptions()
	o.idle = 200 * time.Millisecond
	o.convert = messenger{
		reqMax:     envInt("HTTP_REQUEST_BODY_MAX_SIZE", bodyMax),
		respMax:    envInt("HTTP_RESPONSE_BODY_MAX_SIZE", bodyMax),
		redact:     envBool("REDACT_SENSITIVE_HEADERS", true),
		rawCapture: envBool("ENABLE_RAW_CAPTURE", false),
	}.message
	pattern := env("H2C_EVE_GLOB", "/var/log/suricata/h2c-eve-*.json")
	if _, err := filepath.Match(pattern, ""); err != nil {
		log.Fatalf("H2C_EVE_GLOB %q: %v", pattern, err)
	}
	src := newFollower(pattern)
	var dst sink = printSink{os.Stdout}
	to := "stdout"
	if !envBool("H2C_PRINT", false) {
		s := &syslogSink{
			addr:       net.JoinHostPort(env("SYSLOG_HOST", "127.0.0.1"), env("SYSLOG_PORT", "514")),
			retryDelay: time.Duration(envInt("TCP_RETRY_DELAY", 10)) * time.Second,
		}
		s.connectFirst(ctx, envInt("TCP_MAX_RETRIES", 10))
		dst, to = s, "syslog "+s.addr
	}
	log.Printf("%s -> %s, hold %s, %d workers", pattern, to, o.hold, o.workers)
	ship(ctx, src, dst, o, func() int64 { return int64(len(src.files())) }) // 1 when it keeps up
}

func ship(ctx context.Context, src source, dst sink, o options, waiting func() int64) {
	var c counters
	go report(ctx, waiting, &c)
	run(ctx, src, dst, o, &c)
	logCounters("stopped", -1, &c)
}

func report(ctx context.Context, waiting func() int64, c *counters) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			logCounters("totals", waiting(), c)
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
