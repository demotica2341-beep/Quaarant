package agent

import (
	"io"
	"sync"
	"time"
)

// holds tracks sentinel connections (agentproto.OpHold). qtd opens one before a memory
// snapshot, so the snapshot's memory holds it as an open connection. In every restored copy
// the vsock transport reset that Firecracker sends on restore closes it, but the guest
// handles that reset asynchronously, after resuming. configure waits until every held
// connection has closed: once qtd has its answer, the reset is behind us and can't kill
// the next connection (a copy-in, an exec).
type holds struct {
	mu     sync.Mutex
	open   int
	closed int // since the last configure
	change chan struct{}
}

func newHolds() *holds { return &holds{change: make(chan struct{})} }

// hold counts conn as held, then calls ready (the reply to qtd, so a snapshot taken after
// it sees the count), then blocks until conn fails: the reset, or qtd closing it.
func (h *holds) hold(conn io.Reader, ready func() error) {
	h.mu.Lock()
	h.open++
	h.mu.Unlock()
	if err := ready(); err != nil {
		h.mu.Lock()
		h.open--
		close(h.change)
		h.change = make(chan struct{})
		h.mu.Unlock()
		return
	}
	_, _ = io.Copy(io.Discard, conn)
	h.mu.Lock()
	h.open--
	h.closed++
	close(h.change)
	h.change = make(chan struct{})
	h.mu.Unlock()
}

// settle waits up to timeout for every held connection to close, and returns how many
// closed since the last settle and how many are still open.
func (h *holds) settle(timeout time.Duration) (closed, open int) {
	deadline := time.After(timeout)
	for {
		h.mu.Lock()
		if h.open == 0 {
			closed, h.closed = h.closed, 0
			h.mu.Unlock()
			return closed, 0
		}
		ch := h.change
		h.mu.Unlock()
		select {
		case <-ch:
		case <-deadline:
			h.mu.Lock()
			defer h.mu.Unlock()
			closed, h.closed = h.closed, 0
			return closed, h.open
		}
	}
}
