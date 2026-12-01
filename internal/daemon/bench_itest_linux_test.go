//go:build linux

package daemon

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/demotica2341-beep/Quaarant/internal/backend"
	"github.com/demotica2341-beep/Quaarant/internal/backend/firecracker"
	"github.com/demotica2341-beep/Quaarant/internal/backend/gvisor"
	"github.com/demotica2341-beep/Quaarant/internal/events"
	"github.com/demotica2341-beep/Quaarant/internal/image"
)

// TestITestBenchmarks measures what a user waits for: boot to first exec, restore, fork,
// exec latency, and what recording events costs. It writes a Markdown report to QT_BENCH_OUT
// (`make bench` → docs/BENCHMARKS.md). Sandboxes: alpine:3.22, --net=none, 1 CPU, 512 MiB.
func TestITestBenchmarks(t *testing.T) {
	if os.Getenv("QT_BENCH") != "1" || os.Getenv("QT_ITEST") != "1" || os.Geteuid() != 0 {
		t.Skip("benchmarks: QT_BENCH=1 QT_ITEST=1 as root (sudo make bench)")
	}
	runs := envInt("QT_BENCH_N", 10)
	runsc, err := exec.LookPath("runsc")
	if err != nil {
		t.Skip("runsc not on PATH")
	}
	dir, err := os.MkdirTemp("", "qtbench")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	runscState := filepath.Join(dir, "runsc")
	t.Cleanup(func() {
		for range 64 {
			if exec.Command("umount", "-l", filepath.Join(runscState, "null-netns")).Run() != nil {
				break
			}
		}
	})
	agent := filepath.Join(dir, "qt-agent")
	build := exec.Command("go", "build", "-buildvcs=false", "-o", agent, "github.com/demotica2341-beep/Quaarant/cmd/qt-agent")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build qt-agent: %v\n%s", err, out)
	}
	const cg = "/quarantine-bench"
	gv, err := gvisor.New(gvisor.Config{Runsc: runsc, StateDir: runscState, AgentPath: agent, CgroupParent: cg})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	store := image.NewStore(filepath.Join(dir, "images"))
	img, err := store.Pull(ctx, "alpine:3.22")
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	vm := vmBackendForTest(t, agent, filepath.Join(dir, "fc"), filepath.Join(dir, "vm"), cg)
	var vmCold *firecracker.Backend
	var ext4 string
	if vm != nil {
		t.Cleanup(func() { _ = vm.Close(context.Background()) })
		if ext4, err = store.Ext4(ctx, img); err != nil {
			t.Fatal(err)
		}
		vmCold = coldVM(t, agent, filepath.Join(dir, "fc-cold"), cg)
	} else {
		t.Log("no vm isolation here: gvisor rows only")
	}

	seq := 0
	spec := func(iso backend.Isolation, sink backend.EventSink) backend.Spec {
		seq++
		id := fmt.Sprintf("b%d%04d", map[backend.Isolation]int{backend.IsolationGVisor: 1, backend.IsolationVM: 2}[iso], seq)
		rootfs := img.RootFS
		if iso == backend.IsolationVM {
			rootfs = ext4
		}
		s := backend.Spec{
			ID: id, Image: img.Ref, RootFS: rootfs, Workspace: filepath.Join(dir, "sb", id), Hostname: "qt-" + id,
			User: "65534:65534", Env: []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/tmp"},
			Limits: backend.Limits{CPUMillis: 1000, MemoryBytes: 512 << 20, PIDs: 256}, Network: backend.Network{None: true}, Events: sink,
		}
		if err := os.MkdirAll(s.Workspace, 0o700); err != nil {
			t.Fatal(err)
		}
		return s
	}
	run := func(b backend.Backend, id string, script string) time.Duration {
		t.Helper()
		t0 := time.Now()
		p, err := b.Exec(ctx, id, backend.ExecSpec{Argv: []string{"/bin/sh", "-c", script}, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}})
		if err != nil {
			t.Fatalf("exec in %s: %v", id, err)
		}
		if st, err := p.Wait(ctx); err != nil || st.Code != 0 {
			t.Fatalf("exec in %s: %v %v", id, st, err)
		}
		return time.Since(t0)
	}
	nop := nopEvents{}
	boot := func(b backend.Backend, iso backend.Isolation) func(int) time.Duration {
		return func(int) time.Duration {
			s := spec(iso, nop)
			t0 := time.Now()
			if err := b.Create(ctx, s); err != nil {
				t.Fatalf("create: %v", err)
			}
			if err := b.Start(ctx, s.ID); err != nil {
				t.Fatalf("start: %v", err)
			}
			run(b, s.ID, "true")
			d := time.Since(t0)
			_ = b.Destroy(ctx, s.ID)
			return d
		}
	}
	started := func(b backend.Backend, iso backend.Isolation, sink backend.EventSink) string {
		s := spec(iso, sink)
		if err := b.Create(ctx, s); err != nil {
			t.Fatalf("create: %v", err)
		}
		if err := b.Start(ctx, s.ID); err != nil {
			t.Fatalf("start: %v", err)
		}
		t.Cleanup(func() { _ = b.Destroy(context.Background(), s.ID) })
		return s.ID
	}

	var rows []benchRow
	add := func(what, iso string, n int, f func(i int) time.Duration) {
		_ = f(-1) // warm-up, not counted (caches, golden snapshot builds)
		var ds []time.Duration
		for i := range n {
			ds = append(ds, f(i))
		}
		r := newRow(what, iso, ds)
		t.Logf("%-40s %-8s %s", what, iso, r.cells())
		rows = append(rows, r)
	}

	add("boot to first exec", "gvisor", runs, boot(gv, backend.IsolationGVisor))
	if vm != nil {
		add("boot to first exec (golden snapshot)", "vm", runs, boot(vm, backend.IsolationVM))
		add("boot to first exec (cold kernel boot)", "vm", runs, boot(vmCold, backend.IsolationVM))
	}
	gvID := started(gv, backend.IsolationGVisor, nop)
	add("exec `true` round trip", "gvisor", runs*5, func(int) time.Duration { return run(gv, gvID, "true") })
	if vm != nil {
		vmID := started(vm, backend.IsolationVM, nop)
		add("exec `true` round trip", "vm", runs*5, func(int) time.Duration { return run(vm, vmID, "true") })
		run(vm, vmID, "echo state > /tmp/s; setsid sleep 100000 </dev/null >/dev/null 2>&1 &")
		ref, err := vm.Snapshot(ctx, vmID, backend.SnapshotOptions{Memory: true, Dir: filepath.Join(dir, "snap")})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = vm.DeleteSnapshot(context.Background(), ref) })
		add("snapshot (memory + disk), VM keeps running", "vm", runs, func(i int) time.Duration {
			t0 := time.Now()
			r, err := vm.Snapshot(ctx, vmID, backend.SnapshotOptions{Memory: true, Dir: filepath.Join(dir, fmt.Sprintf("snap%d", i+1))})
			if err != nil {
				t.Fatal(err)
			}
			d := time.Since(t0)
			_ = vm.DeleteSnapshot(ctx, r)
			return d
		})
		add("restore to first exec", "vm", runs, func(int) time.Duration {
			s := spec(backend.IsolationVM, nop)
			t0 := time.Now()
			if err := vm.Restore(ctx, ref, s); err != nil {
				t.Fatalf("restore: %v", err)
			}
			run(vm, s.ID, "cat /tmp/s")
			d := time.Since(t0)
			_ = vm.Destroy(ctx, s.ID)
			return d
		})
		for _, k := range []int{1, 3} {
			add(fmt.Sprintf("fork ×%d to first exec in every child", k), "vm", runs, func(int) time.Duration {
				var kids []backend.Spec
				for range k {
					kids = append(kids, spec(backend.IsolationVM, nop))
				}
				t0 := time.Now()
				if err := vm.Fork(ctx, vmID, kids); err != nil {
					t.Fatalf("fork: %v", err)
				}
				var wg sync.WaitGroup
				for _, c := range kids {
					wg.Go(func() { run(vm, c.ID, "cat /tmp/s") })
				}
				wg.Wait()
				d := time.Since(t0)
				for _, c := range kids {
					_ = vm.Destroy(ctx, c.ID)
				}
				return d
			})
		}
	}

	// What recording costs: a busy workload with events recorded through qtd's event log
	// (validated, rate-limited, appended to disk) and with recording off.
	const workload = `i=0; while [ $i -lt 300 ]; do cat /etc/os-release >/dev/null; echo x > /tmp/f$i; i=$((i+1)); done; rm -f /tmp/f*`
	var over []overheadRow
	measureOverhead := func(b backend.Backend, iso backend.Isolation, note string) {
		logs := filepath.Join(dir, "events-"+string(iso))
		_ = os.MkdirAll(logs, 0o700)
		on := newEventLog(filepath.Join(logs, "on.jsonl"), "bench", nil)
		onID, offID := started(b, iso, on), started(b, iso, backend.NoEvents)
		run(b, onID, workload) // warm-up
		run(b, offID, workload)
		before := countLines(t, filepath.Join(logs, "on.jsonl"))
		var dOn, dOff []time.Duration
		for range runs {
			dOff = append(dOff, run(b, offID, workload))
			dOn = append(dOn, run(b, onID, workload))
		}
		time.Sleep(time.Second) // the last events reach the log
		n := countLines(t, filepath.Join(logs, "on.jsonl")) - before
		o := overheadRow{iso: string(iso), off: newRow("", "", dOff), on: newRow("", "", dOn), events: n / runs, dropped: int(on.Dropped()), note: note}
		t.Logf("overhead %s: off p50 %v, on p50 %v, %d events per run", iso, o.off.p50, o.on.p50, o.events)
		over = append(over, o)
	}
	measureOverhead(gv, backend.IsolationGVisor, "off: no runtime monitoring, no upper-dir watcher")
	if vm != nil {
		measureOverhead(vm, backend.IsolationVM, "off: no host subscription; the agent's in-guest watchers run in both")
	}

	report := renderBench(rows, over, runs, workload)
	if out := os.Getenv("QT_BENCH_OUT"); out != "" {
		if err := os.WriteFile(out, []byte(report), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s", out)
	} else {
		t.Log("\n" + report)
	}
}

type nopEvents struct{}

func (nopEvents) Emit(context.Context, events.Source, events.Payload) error { return nil }

func coldVM(t *testing.T, agent, state, cg string) *firecracker.Backend {
	t.Helper()
	fc, _ := exec.LookPath("firecracker")
	jailer, _ := exec.LookPath("jailer")
	kernels, _ := filepath.Glob(filepath.Join("..", "..", "bin", "kernel", "vmlinux-*-qt"))
	kernel, _ := filepath.Abs(kernels[len(kernels)-1])
	b, err := firecracker.New(firecracker.Config{Firecracker: fc, Jailer: jailer, Kernel: kernel, AgentPath: agent, StateDir: state, CgroupParent: cg, NoGolden: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close(context.Background()) })
	return b
}

type benchRow struct {
	what, iso          string
	n                  int
	p50, p90, min, max time.Duration
}

func newRow(what, iso string, ds []time.Duration) benchRow {
	slices.Sort(ds)
	at := func(q float64) time.Duration { return ds[min(len(ds)-1, int(q*float64(len(ds))))] }
	return benchRow{what: what, iso: iso, n: len(ds), p50: at(0.5), p90: at(0.9), min: ds[0], max: ds[len(ds)-1]}
}

func (r benchRow) cells() string {
	return fmt.Sprintf("%d | %s | %s | %s | %s", r.n, ms(r.p50), ms(r.p90), ms(r.min), ms(r.max))
}

func ms(d time.Duration) string {
	if d < 10*time.Millisecond {
		return strconv.FormatFloat(float64(d.Microseconds())/1000, 'f', 1, 64) + " ms"
	}
	return strconv.FormatInt(d.Milliseconds(), 10) + " ms"
}

type overheadRow struct {
	iso             string
	off, on         benchRow
	events, dropped int
	note            string
}

func countLines(t *testing.T, path string) int {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer func() { _ = f.Close() }()
	n := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		n++
	}
	return n
}

func renderBench(rows []benchRow, over []overheadRow, runs int, workload string) string {
	var b strings.Builder
	b.WriteString("# Benchmarks\n\n")
	b.WriteString("Measured by `sudo make bench` (`TestITestBenchmarks` in `internal/daemon`), on the backends directly (no gRPC hop).\n")
	b.WriteString("Sandboxes: `alpine:3.22`, `--net=none`, 1 CPU, 512 MiB. Each row is " + strconv.Itoa(runs) + " runs (exec latency: " + strconv.Itoa(runs*5) + ") after one warm-up run that is not counted.\n\n")
	b.WriteString(machine())
	b.WriteString("\n## Latency\n\n| What | Isolation | n | p50 | p90 | min | max |\n|---|---|---|---|---|---|---|\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", r.what, r.iso, r.cells())
	}
	b.WriteString("\n## Cost of recording events\n\nThe workload, run alternately with recording on and off in two otherwise identical sandboxes:\n\n```sh\n" + workload + "\n```\n\n")
	b.WriteString("| Isolation | off p50 | on p50 | overhead | events per run | dropped by the rate limit | off means |\n|---|---|---|---|---|---|---|\n")
	for _, o := range over {
		pct := 100 * (float64(o.on.p50) - float64(o.off.p50)) / float64(o.off.p50)
		fmt.Fprintf(&b, "| %s | %s | %s | %+.0f%% | %d | %d | %s |\n", o.iso, ms(o.off.p50), ms(o.on.p50), pct, o.events, o.dropped, o.note)
	}
	b.WriteString(`
## Reading these numbers

- **Boot to first exec** is what ` + "`qt run`" + ` adds before your command starts, minus image
  pulls (cached here). gVisor starts a sandbox kernel in user space. A vm normally resumes
  a pre-booted *golden snapshot* of the guest kernel and agent; a cold kernel boot is the
  fallback when no golden snapshot can be used.
- **Exec round trip** is one ` + "`true`" + `, from the host and back: runsc exec for gVisor,
  vsock to the in-guest agent for a vm.
- **Snapshot and fork** write guest RAM (512 MiB here) to disk, so they scale with
  ` + "`--memory`" + ` and the disk. Each run writes hundreds of MiB, so the slowest runs can take
  several times the median (compare p90 and max with p50); the cause of the slow runs has
  not been isolated. Use small ` + "`--memory`" + ` for VMs you fork.
- **Recording cost** depends heavily on the workload. This one is nothing but exec and file
  events (about 6 per loop iteration), so it is close to the worst case; ordinary builds
  and test runs spend their time computing, not spawning. The percentage varies by several
  points between runs: in development runs on the same machine gVisor measured between
  +11% and +22%, and vm between +19% and +32%. The workload itself runs about 10× faster in
  a vm than under gVisor, because process creation is expensive in gVisor's user-space
  kernel.
- These are one machine's numbers (a WSL2 VM on a desktop CPU, with nested virtualization
  for Firecracker). Run ` + "`sudo make bench`" + ` to measure yours.
`)
	return b.String()
}

func machine() string {
	cpu := "unknown"
	if f, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, l := range strings.Split(string(f), "\n") {
			if k, v, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(k) == "model name" {
				cpu = strings.TrimSpace(v)
				break
			}
		}
	}
	kernel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	first := func(name string, args ...string) string {
		out, _ := exec.Command(name, args...).Output()
		l, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
		return l
	}
	rev := first("git", "-c", "safe.directory=*", "describe", "--tags", "--always", "--dirty") // run as root, in a checkout owned by someone else
	return fmt.Sprintf("| | |\n|---|---|\n| CPU | %s, %d threads |\n| Kernel | %s |\n| runsc | %s |\n| Firecracker | %s |\n| qt | %s |\n| Date | %s |\n",
		cpu, runtime.NumCPU(), strings.TrimSpace(string(kernel)), first("runsc", "--version"), first("firecracker", "--version"), rev, time.Now().UTC().Format(time.DateOnly))
}

func envInt(name string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil && n > 0 {
		return n
	}
	return def
}
