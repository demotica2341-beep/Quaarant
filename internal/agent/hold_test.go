package agent

import (
	"io"
	"testing"
	"time"
)

func TestHoldsSettle(t *testing.T) {
	h := newHolds()
	if closed, open := h.settle(time.Second); closed != 0 || open != 0 {
		t.Fatalf("nothing held: %d %d", closed, open)
	}

	// Two held connections: settle returns only once both are gone.
	var ws []*io.PipeWriter
	for range 2 {
		r, w := io.Pipe()
		ws = append(ws, w)
		go h.hold(r, func() error { return nil })
	}
	for {
		h.mu.Lock()
		n := h.open
		h.mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		_ = ws[0].Close()
		time.Sleep(50 * time.Millisecond)
		_ = ws[1].CloseWithError(io.ErrClosedPipe) // a reset, as the guest sees it
	}()
	start := time.Now()
	closed, open := h.settle(5 * time.Second)
	if closed != 2 || open != 0 || time.Since(start) < 90*time.Millisecond {
		t.Errorf("settle = %d closed, %d open after %v", closed, open, time.Since(start))
	}
	if closed, _ := h.settle(time.Second); closed != 0 {
		t.Errorf("closed is counted since the last settle: %d", closed)
	}

	// One that never closes: settle gives up at the timeout.
	r, w := io.Pipe()
	defer func() { _ = w.Close() }()
	go h.hold(r, func() error { return nil })
	time.Sleep(10 * time.Millisecond)
	if closed, open := h.settle(30 * time.Millisecond); closed != 0 || open != 1 {
		t.Errorf("timeout: %d closed, %d open", closed, open)
	}
}
