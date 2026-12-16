package main

import (
	"io"
	"sync"
	"time"
)

// The existing ReverseProxy still owns HTTP rewriting, backend selection,
// response validation and the 101. Its io.Copy calls select these two bounded
// relay methods instead of an untracked Read/Write loop. No second parser.
const wsCloseGrace = 5 * time.Second
const (
	wsToBackend uint8 = 1 << iota
	wsToClient
	wsBothDirections = wsToBackend | wsToClient
)

type wsRelay struct {
	mu                           sync.Mutex
	copies                       sync.WaitGroup
	done                         chan struct{}
	started, finished, forwarded uint8
	closing, sealed, stopped     bool
	timer                        *time.Timer
	closeDeadline                time.Time
}

func newWSRelay() *wsRelay { return &wsRelay{done: make(chan struct{})} }

func (r *wsRelay) begin(direction uint8) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sealed || r.stopped || r.started&direction != 0 {
		return false
	}
	r.started |= direction
	r.copies.Add(1)
	return true
}
func (r *wsRelay) finish(direction uint8) {
	r.mu.Lock()
	r.finished |= direction
	r.mu.Unlock()
	r.copies.Done()
}

// Fence late copy entry before waiting. If an upgrade failed before copies
// started, do not wait for nonexistent workers. A late worker cannot access
// parser/transport state. Only actual completion of BOTH methods is reported.
func (r *wsRelay) sealAndJoin() {
	r.mu.Lock()
	r.sealed = true
	r.mu.Unlock()
	r.copies.Wait()
}
func (r *wsRelay) shutdown() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return
	}
	r.stopped = true
	if r.timer != nil {
		r.timer.Stop()
	}
	close(r.done)
}
func (r *wsRelay) observeClose(s *wsSession) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped || r.closing {
		return
	}
	r.closing = true
	r.closeDeadline = time.Now().Add(wsCloseGrace)
	// The deadline starts at validated close, not after a potentially blocked
	// write. It never slides and cannot extend the session's absolute deadline.
	r.timer = time.AfterFunc(wsCloseGrace, func() {
		r.mu.Lock()
		expired := !r.stopped && r.forwarded != wsBothDirections
		r.mu.Unlock()
		if expired {
			s.stopReason(wsEndCloseTimeout)
		}
	})
}
func (r *wsRelay) isClosing() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closing
}
func (r *wsRelay) markForwarded(s *wsSession, direction uint8) {
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return
	}
	if !r.closing || !time.Now().Before(r.closeDeadline) {
		r.mu.Unlock()
		s.stopReason(wsEndCloseTimeout)
		return
	}
	r.forwarded |= direction
	both := r.forwarded == wsBothDirections
	if both && r.timer != nil {
		r.timer.Stop()
	}
	r.mu.Unlock()
	if both {
		s.stopReason(wsEndPeerClose)
	}
}
func (r *wsRelay) snapshot() (closing, bothForwarded, bothJoined bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closing, r.forwarded == wsBothDirections, r.finished == wsBothDirections
}

// Set the absolute frontend deadline only after the validated 101 has been
// flushed and ReverseProxy starts copying. Until then the shorter handshake
// bound stays in force for extended sessions.
func (s *wsSession) startRelay(direction uint8) bool {
	if s.relay == nil || !s.relay.begin(direction) {
		return false
	}
	s.mu.Lock()
	ok := !s.stopped && s.frontend != nil && s.frontend.SetDeadline(s.deadline) == nil
	s.mu.Unlock()
	if !ok {
		s.stopReason(wsEndIO)
		s.relay.finish(direction)
	}
	return ok
}

// Write exactly the validated bytes or terminate. Counts are local writes,
// not acknowledgements by the application or proof of network delivery.
func wsWriteAll(w io.Writer, b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		n, err := w.Write(b)
		if n < 0 || n > len(b) {
			return total, io.ErrShortWrite
		}
		total += n
		b = b[n:]
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

// io.Copy selects ReaderFrom for client->backend (wsBufferedConn deliberately
// exposes only net.Conn), and WriterTo for backend->client. Both methods wait
// after their own close frame until the reciprocal close or a hard stop.
func (d *wsDuplex) ReadFrom(src io.Reader) (int64, error) {
	if !d.session.startRelay(wsToBackend) {
		return 0, io.ErrClosedPipe
	}
	defer d.session.relay.finish(wsToBackend)
	defer d.session.stopReason(wsEndIO)
	var total int64
	var buf [32 << 10]byte
	for {
		if d.in.closed {
			d.session.relay.markForwarded(d.session, wsToBackend)
			<-d.session.relay.done
			return total, nil
		}
		select {
		case <-d.session.relay.done:
			return total, io.ErrClosedPipe
		default:
		}
		n, err := src.Read(buf[:])
		if n > 0 {
			k, e := d.Write(buf[:n])
			total += int64(k)
			if e != nil {
				return total, e
			}
			if d.in.closed {
				continue
			}
		}
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrNoProgress
		}
	}
}
func (d *wsDuplex) WriteTo(dst io.Writer) (int64, error) {
	if !d.session.startRelay(wsToClient) {
		return 0, io.ErrClosedPipe
	}
	defer d.session.relay.finish(wsToClient)
	defer d.session.stopReason(wsEndIO)
	var total int64
	var buf [32 << 10]byte
	for {
		if d.out.closed && d.ready.Len() == 0 {
			d.session.relay.markForwarded(d.session, wsToClient)
			<-d.session.relay.done
			return total, nil
		}
		select {
		case <-d.session.relay.done:
			return total, io.ErrClosedPipe
		default:
		}
		n, err := d.Read(buf[:])
		if n > 0 {
			k, e := wsWriteAll(dst, buf[:n])
			total += int64(k)
			if e != nil {
				return total, e
			}
		}
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrNoProgress
		}
	}
}
