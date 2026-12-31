package main

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"time"
)

const syslogTimeout = 10 * time.Second // to connect, and for one write

// syslogSink sends messages over TCP in the envelope of http_custom.lua. Like the Lua
// script it drops them while the server is away: waiting would leave the EVE files to fill
// the sensor's disk.
type syslogSink struct {
	addr       string
	retryDelay time.Duration
	conn       net.Conn
	nextTry    time.Time
}

// connectFirst tries until the server answers, at most retries+1 times.
func (s *syslogSink) connectFirst(ctx context.Context, retries int) {
	for i := 0; ctx.Err() == nil && !s.connect(ctx) && i < retries; i++ {
		sleep(ctx, s.retryDelay)
	}
}

func (s *syslogSink) connect(ctx context.Context) bool {
	d := net.Dialer{Timeout: syslogTimeout}
	conn, err := d.DialContext(ctx, "tcp", s.addr)
	if err != nil {
		s.nextTry = time.Now().Add(s.retryDelay)
		log.Printf("cannot connect to the syslog server: %v", err)
		return false
	}
	log.Printf("connected to the syslog server %s", s.addr)
	s.conn = conn
	// The server never answers. Reading notices when it closes the connection; without
	// it, the next batch would be written into the void and only the one after it fail.
	go func() {
		io.Copy(io.Discard, conn)
		conn.Close()
	}()
	return true
}

func (s *syslogSink) Push(ctx context.Context, messages [][]byte) error {
	var b bytes.Buffer
	prefix := "<13>" + time.Now().Format("Jan 02 15:04:05") + " suricata pcap: "
	for _, m := range messages {
		b.WriteString(prefix)
		b.Write(m)
		b.WriteByte('\n')
	}
	for range 2 { // a connection that broke is replaced once
		if s.conn == nil && (time.Now().Before(s.nextTry) || !s.connect(ctx)) {
			return errDropped
		}
		s.conn.SetWriteDeadline(time.Now().Add(syslogTimeout))
		if _, err := s.conn.Write(b.Bytes()); err == nil {
			return nil
		}
		s.conn.Close()
		s.conn = nil
	}
	return errDropped
}

// printSink writes the bare messages, for tests.
type printSink struct{ w io.Writer }

func (p printSink) Push(_ context.Context, messages [][]byte) error {
	_, err := p.w.Write(append(bytes.Join(messages, []byte("\n")), '\n'))
	return err
}
