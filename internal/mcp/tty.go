package mcp

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
)

var ttyMu sync.Mutex // one question at a time

// TTYApprover asks on the controlling terminal (/dev/tty: stdin and stdout carry the protocol).
// It returns nil when there is no terminal.
func TTYApprover() Approver {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil
	}
	_ = f.Close()
	return func(ctx context.Context, question string) (bool, error) {
		ttyMu.Lock()
		defer ttyMu.Unlock()
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			return false, errNoApprover
		}
		defer func() { _ = tty.Close() }()
		answer := make(chan string, 1)
		go func() {
			fmt.Fprintf(tty, "\nqt mcp: %s [y/N] ", question)
			line, _ := bufio.NewReader(tty).ReadString('\n')
			answer <- strings.ToLower(strings.TrimSpace(line))
		}()
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case a := <-answer:
			return a == "y" || a == "yes", nil
		}
	}
}
