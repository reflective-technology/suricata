package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"sort"
)

const readChunk = 4 << 20

// follower reads Suricata's rotated EVE files in name order. Each file is deleted once it
// has been read to the end and a newer one exists.
type follower struct {
	pattern string
	path    string
	f       *os.File
	partial []byte   // a last line whose newline has not been written yet
	lines   []string // read, not handed out yet
	buf     []byte
}

func newFollower(pattern string) *follower {
	return &follower{pattern: pattern, buf: make([]byte, readChunk)}
}

func (f *follower) files() []string {
	files, _ := filepath.Glob(f.pattern) // the only error is a malformed pattern, see main
	sort.Strings(files)
	return files
}

// Pop returns up to n lines; fewer only when Suricata has written no more.
func (f *follower) Pop(ctx context.Context, n int) ([]string, error) {
	for len(f.lines) < n && ctx.Err() == nil {
		more, err := f.fill()
		if err != nil {
			return nil, err
		}
		if !more {
			break
		}
	}
	n = min(n, len(f.lines))
	out := f.lines[:n:n]
	f.lines = f.lines[n:]
	return out, nil
}

// fill reads the next chunk, or moves on to the next file. false: nothing new.
func (f *follower) fill() (bool, error) {
	if f.f == nil {
		files := f.files()
		if len(files) == 0 {
			return false, nil
		}
		file, err := os.Open(files[0])
		if err != nil {
			return false, err
		}
		f.path, f.f = files[0], file
	}
	got, err := f.read()
	if got || err != nil {
		return got, err
	}
	files := f.files()
	if len(files) == 0 || files[len(files)-1] <= f.path {
		return false, nil
	}
	// Suricata has moved on. It may have written to this file between the read and the
	// listing, so only an empty read after the listing is the end.
	got, err = f.read()
	if got || err != nil {
		return got, err
	}
	if len(f.partial) > 0 {
		f.lines = append(f.lines, string(f.partial))
		f.partial = nil
	}
	f.f.Close()
	f.f = nil
	return true, os.Remove(f.path)
}

func (f *follower) read() (bool, error) {
	n, err := f.f.Read(f.buf)
	if n == 0 {
		if err == io.EOF {
			err = nil
		}
		return false, err
	}
	data := append(f.partial, f.buf[:n]...)
	for {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			break
		}
		if i > 0 {
			f.lines = append(f.lines, string(data[:i]))
		}
		data = data[i+1:]
	}
	f.partial = bytes.Clone(data)
	return true, nil
}
