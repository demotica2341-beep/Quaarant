//go:build linux

package firecracker

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/demotica2341-beep/Quaarant/internal/backend"
)

// TestITestRestoredVMReady: a restored VM is usable the moment Restore/Fork returns. On every
// restore Firecracker sends the guest a vsock transport reset, which the guest handles
// asynchronously; if Restore returned before that, the reset would kill the next connection
// (seen in CI as "copy in: ... broken pipe" right after a fork). Rounds of fork-then-use-at-once.
func TestITestRestoredVMReady(t *testing.T) {
	v := setupVM(t)
	ctx := context.Background()
	rounds := 6
	if s := os.Getenv("QT_READY_ROUNDS"); s != "" {
		rounds, _ = strconv.Atoi(s)
	}
	lim := backend.Limits{CPUMillis: 1000, MemoryBytes: 256 << 20, PIDs: 64}
	p := v.start(t, "rdy", lim)
	spec := func(id string) backend.Spec {
		s := backend.Spec{
			ID: id, Image: v.Img.Ref, RootFS: v.Ext4, Workspace: filepath.Join(v.Data, "sb", id), Hostname: "qt-" + id,
			User: p.User, Env: p.Env, Limits: lim, Network: backend.Network{None: true}, Events: nopSink{},
		}
		if err := os.MkdirAll(s.Workspace, 0o700); err != nil {
			t.Fatal(err)
		}
		return s
	}
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	_ = tw.WriteHeader(&tar.Header{Name: "f.txt", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("ok"))
	_ = tw.Close()

	failures := 0
	for r := range rounds {
		var kids []backend.Spec
		for i := range 3 {
			kids = append(kids, spec(fmt.Sprintf("rdy%d%d", r, i)))
		}
		t0 := time.Now()
		if err := v.B.Fork(ctx, p.ID, kids); err != nil {
			t.Fatalf("round %d: fork: %v", r, err)
		}
		forked := time.Since(t0)
		for _, k := range kids { // the reset was seen and waited for before Fork returned
			if bx, err := v.B.lookup(k.ID); err != nil || bx.resets < 1 {
				t.Errorf("round %d, %s: configure saw no reset of the held connection (%v)", r, k.ID, err)
			}
		}
		var wg sync.WaitGroup
		var mu sync.Mutex
		for _, k := range kids {
			wg.Go(func() { // straight away, in parallel, like an agent trying three fixes
				err := v.B.CopyIn(ctx, k.ID, "/tmp/w", bytes.NewReader(tb.Bytes()))
				if err == nil {
					var out bytes.Buffer
					var pr backend.Process
					if pr, err = v.B.Exec(ctx, k.ID, backend.ExecSpec{Argv: []string{"cat", "/tmp/w/f.txt"}, Stdout: &out}); err == nil {
						if st, werr := pr.Wait(ctx); werr != nil || st.Code != 0 || out.String() != "ok" {
							err = fmt.Errorf("exec: %w; status %v, output %q", werr, st, out.String())
						}
					}
				}
				if err != nil {
					mu.Lock()
					failures++
					mu.Unlock()
					t.Errorf("round %d, %s: %v", r, k.ID, err)
				}
			})
		}
		wg.Wait()
		t.Logf("round %d: fork x3 %v, then copy-in + exec in each", r, forked.Round(time.Millisecond))
		for _, k := range kids {
			if err := v.B.Destroy(ctx, k.ID); err != nil {
				t.Errorf("destroy %s: %v", k.ID, err)
			}
		}
	}
	t.Logf("%d of %d uses failed", failures, rounds*3)
}
