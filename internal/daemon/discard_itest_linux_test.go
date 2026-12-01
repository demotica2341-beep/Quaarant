//go:build linux

package daemon

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	qtdv1 "github.com/demotica2341-beep/Quaarant/internal/api/qtd/v1"
	"github.com/demotica2341-beep/Quaarant/internal/backend"
	"github.com/demotica2341-beep/Quaarant/internal/backend/firecracker"
	"github.com/demotica2341-beep/Quaarant/internal/backend/gvisor"
	"github.com/demotica2341-beep/Quaarant/internal/image"
	"github.com/demotica2341-beep/Quaarant/internal/netpol"
)

// TestITestDiscardLeavesNothing (M8-T1, invariant 7): after a workload that uses everything
// that leaves state on the host (links, nftables, honeytokens, copies, events, snapshots,
// restore, fork, a failed create), removing it all through the API puts the host back exactly
// as it was: files in the data and state dirs, mounts, cgroups, netns, links, nftables,
// device-mapper volumes and processes. Caches (images, golden snapshots) are warmed first so
// they are part of the baseline.
func TestITestDiscardLeavesNothing(t *testing.T) {
	if os.Getenv("QT_ITEST") != "1" || os.Geteuid() != 0 {
		t.Skip("integration test: QT_ITEST=1 as root, with runsc, nftables and network")
	}
	runsc, err := exec.LookPath("runsc")
	if err != nil {
		t.Skip("runsc not on PATH")
	}
	dir, err := os.MkdirTemp("", "qtdisc") // short: unix socket paths live under it
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	data, runscState, fcState := filepath.Join(dir, "data"), filepath.Join(dir, "runsc"), filepath.Join(dir, "fc")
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
	const cg = "/quarantine-itest-discard"
	gv, err := gvisor.New(gvisor.Config{Runsc: runsc, StateDir: runscState, AgentPath: agent, CgroupParent: cg})
	if err != nil {
		t.Fatal(err)
	}
	backends := []backend.Backend{gv}
	vm := vmBackendForTest(t, agent, fcState, filepath.Join(data, "vm"), cg)
	if vm != nil {
		backends = append(backends, vm)
		t.Cleanup(func() { _ = vm.Close(context.Background()) })
	} else {
		t.Log("no /dev/kvm, firecracker or guest kernel: gvisor only")
	}
	n := rand.IntN(200)
	tag := fmt.Sprintf("x%02x", n)
	nm, err := netpol.New(context.Background(), netpol.Config{
		Tag: tag, Pool: netip.MustParsePrefix(fmt.Sprintf("10.237.%d.0/24", n)),
		ProxyPort: netpol.DefaultProxyPort, DNSPort: netpol.DefaultDNSPort,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nm.Close(context.Background()) })
	svc, err := New(Options{DataDir: data, Backends: backends, Images: image.NewStore(filepath.Join(data, "images")), Net: nm})
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "qtd.sock")
	lis, authz, err := Listen(sock, "quarantine", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, lis, svc, authz) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	conn, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	c := qtdv1.NewSandboxServiceClient(conn)
	h := &harness{client: c, wait: 3 * time.Minute}
	bg := context.Background()

	create := func(iso qtdv1.Isolation, np *qtdv1.NetPolicy) string {
		t.Helper()
		cctx, ccancel := context.WithTimeout(bg, 5*time.Minute)
		defer ccancel()
		resp, err := c.Create(cctx, &qtdv1.CreateRequest{
			Image: "alpine:3.22", Isolation: iso, Net: np, Honeytokens: true,
			Limits: &qtdv1.Limits{CpuMillis: 1000, MemoryBytes: 512 << 20, Pids: 128},
		})
		if err != nil {
			t.Fatalf("create: %v", err)
		}
		return resp.GetSandbox().GetId()
	}
	sh := func(id, script string) {
		t.Helper()
		if r := h.exec(t, start(id, "/bin/sh", "-c", script)); r.err != nil || r.exit.GetCode() != 0 {
			t.Fatalf("%s: %q: %+v", id, script, r)
		}
	}
	destroy := func(ids ...string) {
		t.Helper()
		for _, id := range ids {
			if _, err := c.Destroy(bg, &qtdv1.DestroyRequest{SandboxId: id}); err != nil {
				t.Errorf("destroy %s: %v", id, err)
			}
		}
	}
	logNet := &qtdv1.NetPolicy{Mode: qtdv1.NetPolicy_MODE_LOG}
	gvISO, vmISO := qtdv1.Isolation_ISOLATION_GVISOR, qtdv1.Isolation_ISOLATION_VM

	// Warm the caches (image, golden snapshots with and without a NIC), then the baseline.
	warm := []string{create(gvISO, logNet)}
	if vm != nil {
		warm = append(warm, create(vmISO, nil), create(vmISO, logNet))
	}
	destroy(warm...)
	dirs := []string{data, runscState, fcState}
	before := hostState(t, dirs, cg, tag)
	t.Logf("baseline: %s", summary(before))

	// The workload.
	gv1 := create(gvISO, logNet)
	sh(gv1, "echo data > /tmp/f; mkdir -p /tmp/d; cat ~/.aws/credentials >/dev/null; wget -q -T 5 -O /dev/null http://example.com/ || true")
	copyInOut(t, c, gv1)
	// Control: while it runs, the fingerprint sees it in every kind a sandbox touches.
	live := hostState(t, dirs, cg, tag)
	// (nftables has no per-sandbox state: one ruleset matches every link by name prefix; it is
	// still compared below, in case that changes.)
	for _, kind := range []string{"file", "mount", "cgroup", "netns", "link", "process"} {
		if !slices.ContainsFunc(live[kind], func(x string) bool { return !slices.Contains(before[kind], x) }) {
			t.Errorf("control: a running sandbox shows nothing new in %q: the check would be blind there", kind)
		}
	}
	t.Logf("live:     %s", summary(live))
	if _, err := c.Diff(bg, &qtdv1.DiffRequest{SandboxId: gv1}); err != nil {
		t.Errorf("diff: %v", err)
	}
	ectx, ecancel := context.WithTimeout(bg, 2*time.Second)
	if st, err := c.Events(ectx, &qtdv1.EventsRequest{SandboxId: gv1, Follow: true}); err == nil {
		for {
			if _, err := st.Recv(); err != nil {
				break
			}
		}
	}
	ecancel()
	gv2 := create(gvISO, nil)
	sh(gv2, "echo hi")
	gv3 := create(gvISO, &qtdv1.NetPolicy{Mode: qtdv1.NetPolicy_MODE_ALLOW, AllowDomains: []string{"example.com"}})
	sh(gv3, "setsid sleep 1000 </dev/null >/dev/null 2>&1 &") // still running when destroyed
	if _, err := c.Create(bg, &qtdv1.CreateRequest{Image: "qt-no-such-image-" + tag + ":1"}); err == nil {
		t.Error("create from a missing image succeeded")
	}
	destroy(gv1, gv2, gv3)
	if vm != nil {
		v1 := create(vmISO, logNet)
		sh(v1, "echo state > /tmp/s; setsid sleep 1000 </dev/null >/dev/null 2>&1 &")
		copyInOut(t, c, v1)
		snap, err := c.Snapshot(bg, &qtdv1.SnapshotRequest{SandboxId: v1, IncludeMemory: true})
		if err != nil {
			t.Fatalf("snapshot: %v", err)
		}
		disk, err := c.Snapshot(bg, &qtdv1.SnapshotRequest{SandboxId: v1})
		if err != nil {
			t.Fatalf("disk snapshot: %v", err)
		}
		r, err := c.Restore(bg, &qtdv1.RestoreRequest{SnapshotId: snap.GetSnapshotId()})
		if err != nil {
			t.Fatalf("restore: %v", err)
		}
		f, err := c.Fork(bg, &qtdv1.ForkRequest{SandboxId: v1, Count: 2})
		if err != nil {
			t.Fatalf("fork: %v", err)
		}
		kids := []string{r.GetSandbox().GetId()}
		for _, s := range f.GetSandboxes() {
			kids = append(kids, s.GetId())
		}
		if _, err := c.Diff(bg, &qtdv1.DiffRequest{SandboxId: kids[1], AgainstSandboxId: v1}); err != nil {
			t.Errorf("diff against: %v", err)
		}
		destroy(append(kids, v1)...)
		for _, s := range []string{snap.GetSnapshotId(), disk.GetSnapshotId()} {
			if _, err := c.DeleteSnapshot(bg, &qtdv1.DeleteSnapshotRequest{SnapshotId: s}); err != nil {
				t.Errorf("delete snapshot %s: %v", s, err)
			}
		}
	}
	if ls, err := c.List(bg, &qtdv1.ListRequest{}); err != nil || len(ls.GetSandboxes()) != 0 {
		t.Errorf("still listed: %v %v", ls.GetSandboxes(), err)
	}

	after := hostState(t, dirs, cg, tag)
	t.Logf("after:    %s", summary(after))
	for _, kind := range slices.Sorted(func(yield func(string) bool) {
		for k := range after {
			if !yield(k) {
				return
			}
		}
	}) {
		for _, x := range after[kind] {
			if !slices.Contains(before[kind], x) {
				t.Errorf("left behind (%s): %s", kind, x)
			}
		}
	}
}

func vmBackendForTest(t *testing.T, agent, state, data, cg string) *firecracker.Backend {
	t.Helper()
	if _, err := os.Stat("/dev/kvm"); err != nil {
		return nil
	}
	fc, err1 := exec.LookPath("firecracker")
	jailer, err2 := exec.LookPath("jailer")
	kernels, _ := filepath.Glob(filepath.Join("..", "..", "bin", "kernel", "vmlinux-*-qt"))
	if err1 != nil || err2 != nil || len(kernels) == 0 {
		return nil
	}
	kernel, _ := filepath.Abs(kernels[len(kernels)-1])
	b, err := firecracker.New(firecracker.Config{
		Firecracker: fc, Jailer: jailer, Kernel: kernel, AgentPath: agent,
		StateDir: state, CgroupParent: cg, DataDir: data,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func copyInOut(t *testing.T, c qtdv1.SandboxServiceClient, id string) {
	t.Helper()
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	_ = tw.WriteHeader(&tar.Header{Name: "in.txt", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("in"))
	_ = tw.Close()
	st, err := c.CopyIn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Send(&qtdv1.CopyInRequest{Msg: &qtdv1.CopyInRequest_Header_{Header: &qtdv1.CopyInRequest_Header{SandboxId: id, Dir: "/tmp/w"}}})
	_ = st.Send(&qtdv1.CopyInRequest{Msg: &qtdv1.CopyInRequest_TarChunk{TarChunk: tb.Bytes()}})
	if _, err := st.CloseAndRecv(); err != nil {
		t.Fatalf("copy in: %v", err)
	}
	out, err := c.CopyOut(context.Background(), &qtdv1.CopyOutRequest{SandboxId: id, Path: "/tmp/w"})
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := out.Recv(); err != nil {
			if !errors.Is(err, io.EOF) {
				t.Errorf("copy out: %v", err)
			}
			break
		}
	}
}

var (
	counterRe = regexp.MustCompile(`counter packets \d+ bytes \d+`)
	expiresRe = regexp.MustCompile(`(timeout|expires) [0-9hms.]+`)
)

// hostState is everything a sandbox could leave on the host, by kind.
func hostState(t *testing.T, dirs []string, cgroupParent, tag string) map[string][]string {
	t.Helper()
	s := map[string][]string{}
	for _, d := range dirs {
		_ = filepath.WalkDir(d, func(p string, _ fs.DirEntry, err error) error {
			if err == nil {
				s["file"] = append(s["file"], p)
			}
			return nil
		})
	}
	if mi, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
		for _, l := range strings.Split(string(mi), "\n") {
			f := strings.Fields(l)
			if len(f) > 4 && slices.ContainsFunc(dirs, func(d string) bool { return strings.HasPrefix(f[4], d) }) {
				s["mount"] = append(s["mount"], f[4])
			}
		}
	}
	_ = filepath.WalkDir(filepath.Join("/sys/fs/cgroup", cgroupParent), func(p string, de fs.DirEntry, err error) error {
		if err == nil && de.IsDir() {
			s["cgroup"] = append(s["cgroup"], p)
		}
		return nil
	})
	lines := func(kind string, keep func(string) bool, name string, args ...string) {
		out, _ := exec.Command(name, args...).Output()
		for _, l := range strings.Split(string(out), "\n") {
			if l = strings.TrimSpace(l); l != "" && keep(l) {
				s[kind] = append(s[kind], l)
			}
		}
	}
	hasTag := func(l string) bool { return strings.Contains(l, tag) }
	lines("netns", hasTag, "ip", "netns", "list")
	lines("link", func(l string) bool { f := strings.Fields(l); return len(f) > 1 && strings.HasPrefix(f[1], tag) }, "ip", "-o", "link")
	lines("dm", func(l string) bool { return strings.Contains(l, "qt-") }, "dmsetup", "ls")
	lines("process", func(l string) bool {
		return slices.ContainsFunc(dirs, func(d string) bool { return strings.Contains(l, d) }) && !strings.Contains(l, ".test")
	}, "ps", "-eo", "args")
	if out, err := exec.Command("nft", "list", "table", "inet", "quarantine_"+tag).Output(); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			l = expiresRe.ReplaceAllString(counterRe.ReplaceAllString(strings.TrimSpace(l), "counter"), "$1 _")
			if l != "" {
				s["nft"] = append(s["nft"], l)
			}
		}
	}
	return s
}

func summary(s map[string][]string) string {
	var b strings.Builder
	for _, k := range []string{"file", "mount", "cgroup", "netns", "link", "nft", "dm", "process"} {
		fmt.Fprintf(&b, "%s=%d ", k, len(s[k]))
	}
	return b.String()
}
