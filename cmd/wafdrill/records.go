package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Drill request IDs are exactly 32 lowercase hex characters, the format the
// WAF accepts as a client X-Request-ID and retains in its access audit and
// security history. The first 8 characters identify the drill run, the rest
// are a zero-padded sequence number, so every ID is unique within a run and
// can be recognised in WAF events, backend receipts and SIEM payloads.
const (
	runIDLen     = 8
	requestIDLen = 32
)

var hexIDPattern = regexp.MustCompile(`[0-9a-f]{32}`)

func newRunID() (string, error) {
	var b [runIDLen / 2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate run id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func validRunID(s string) bool {
	if len(s) != runIDLen {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && strings.ToLower(s) == s
}

func requestID(run string, seq uint64) string {
	return fmt.Sprintf("%s%024x", run, seq)
}

func validRequestID(s string) bool {
	return len(s) == requestIDLen && hexIDPattern.MatchString(s)
}

// drillIDsIn extracts every drill request ID of the given run from a payload.
func drillIDsIn(run string, payload []byte) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range hexIDPattern.FindAll(payload, -1) {
		id := string(m)
		if strings.HasPrefix(id, run) && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// SentRecord is one generator attempt.
type SentRecord struct {
	ID        string    `json:"id"`
	Seq       uint64    `json:"seq"`
	Kind      string    `json:"kind"` // normal | attack
	Session   int       `json:"session"`
	SentAt    time.Time `json:"sent_at"`
	DoneAt    time.Time `json:"done_at"`
	Status    int       `json:"status"`
	Error     string    `json:"error,omitempty"`
	EchoedID  string    `json:"echoed_id,omitempty"` // X-Request-ID returned by the WAF
	Via       string    `json:"via,omitempty"`       // WAF node address as seen by the backend
	SessionIn string    `json:"session_in,omitempty"`
}

// Receipt is one request observed by the drill backend.
type Receipt struct {
	ID      string    `json:"id"`
	At      time.Time `json:"at"`
	Remote  string    `json:"remote"` // the WAF node that forwarded the request
	Host    string    `json:"host"`
	Method  string    `json:"method"`
	Path    string    `json:"path"`
	Session string    `json:"session,omitempty"`
	Backend string    `json:"backend"`
}

// EventRecord is one security event delivered to the drill receiver.
type EventRecord struct {
	At        time.Time `json:"at"`
	Transport string    `json:"transport"` // webhook | syslog-udp | syslog-tcp
	Source    string    `json:"source"`
	IDs       []string  `json:"ids"`
	Bytes     int       `json:"bytes"`
}

// jsonlWriter appends JSON lines with a hard record cap so an unattended
// drill cannot fill the disk.
type jsonlWriter struct {
	mu      sync.Mutex
	f       *os.File
	w       *bufio.Writer
	limit   int
	written int
	dropped int
}

func createJSONL(path string, limit int) (*jsonlWriter, error) {
	if limit <= 0 {
		return nil, errors.New("record limit must be positive")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &jsonlWriter{f: f, w: bufio.NewWriterSize(f, 64<<10), limit: limit}, nil
}

func (j *jsonlWriter) write(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.written >= j.limit {
		j.dropped++
		return nil
	}
	j.written++
	if _, err := j.w.Write(append(b, '\n')); err != nil {
		return err
	}
	return nil
}

func (j *jsonlWriter) flush() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.w.Flush()
}

func (j *jsonlWriter) close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	err := j.w.Flush()
	if e := j.f.Sync(); err == nil {
		err = e
	}
	if e := j.f.Close(); err == nil {
		err = e
	}
	if j.dropped > 0 && err == nil {
		err = fmt.Errorf("record limit %d reached; %d records not written", j.limit, j.dropped)
	}
	return err
}

func readJSONL[T any](path string, limit int) ([]T, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []T
	dec := json.NewDecoder(bufio.NewReader(f))
	for {
		var v T
		if err := dec.Decode(&v); err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return nil, fmt.Errorf("%s record %d: %w", path, len(out)+1, err)
		}
		out = append(out, v)
		if len(out) > limit {
			return nil, fmt.Errorf("%s exceeds %d records", path, limit)
		}
	}
}
