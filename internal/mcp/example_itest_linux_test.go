//go:build linux

package mcp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	qtdv1 "github.com/demotica2341-beep/Quaarant/internal/api/qtd/v1"
	"github.com/demotica2341-beep/Quaarant/internal/backend"
	"github.com/demotica2341-beep/Quaarant/internal/backend/firecracker"
	"github.com/demotica2341-beep/Quaarant/internal/daemon"
	"github.com/demotica2341-beep/Quaarant/internal/image"
)

// TestITestExampleAgent runs examples/agent/fix_three_ways.py (the Python SDK, through `qt mcp`)
// against a real qtd on Firecracker, on a pseudo-terminal, and plays the human: it answers the
// export question only once it has been asked, and checks nothing reached the host before.
func TestITestExampleAgent(t *testing.T) {
	if os.Getenv("QT_ITEST") != "1" || os.Geteuid() != 0 {
		t.Skip("integration test: QT_ITEST=1 as root (needs /dev/kvm, firecracker, jailer, a guest kernel, python3)")
	}
	if _, err := os.Stat("/dev/kvm"); err != nil {
		t.Skip("no /dev/kvm")
	}
	fc, err1 := exec.LookPath("firecracker")
	jailer, err2 := exec.LookPath("jailer")
	python, err3 := exec.LookPath("python3")
	if err1 != nil || err2 != nil || err3 != nil {
		t.Skip("firecracker, jailer or python3 not on PATH")
	}
	kernel := os.Getenv("QT_VM_KERNEL")
	if kernel == "" {
		matches, _ := filepath.Glob(filepath.Join("..", "..", "bin", "kernel", "vmlinux-*-qt"))
		if len(matches) == 0 {
			t.Skip("no guest kernel: run scripts/build-kernel.sh or set QT_VM_KERNEL")
		}
		kernel = matches[len(matches)-1]
	}
	kernel, _ = filepath.Abs(kernel)
	data, err := os.MkdirTemp("", "qtmcp") // short: unix socket paths live under it
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(data) })
	bin := filepath.Join(data, "bin")
	for name, pkg := range map[string]string{"qt-agent": "cmd/qt-agent", "qt": "cmd/qt"} {
		build := exec.Command("go", "build", "-buildvcs=false", "-o", filepath.Join(bin, name), "github.com/demotica2341-beep/Quaarant/"+pkg)
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", name, err, out)
		}
	}
	be, err := firecracker.New(firecracker.Config{
		Firecracker: fc, Jailer: jailer, Kernel: kernel, AgentPath: filepath.Join(bin, "qt-agent"),
		StateDir: filepath.Join(data, "fc"), CgroupParent: "/quarantine-itest-mcp", DataDir: data,
		Logger: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = be.Close(context.Background()) })
	svc, err := daemon.New(daemon.Options{DataDir: filepath.Join(data, "qtd"), Backends: []backend.Backend{be}, Images: image.NewStore(filepath.Join(data, "images"))})
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(data, "qtd.sock")
	lis, authz, err := daemon.Listen(sock, "quarantine", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.Serve(ctx, lis, svc, authz) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})

	root := t.TempDir()
	for _, tc := range []struct {
		answer string
		code   int
		kept   bool
	}{{"n", 2, false}, {"y", 0, true}} {
		t.Run("answer "+tc.answer, func(t *testing.T) {
			start := time.Now()
			out, code, sawPrompt := runOnPTY(t, tc.answer, func() {
				if _, err := os.Stat(filepath.Join(root, "fixed")); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("something reached the host before the human answered: %v", err)
				}
			}, python, "-I", filepath.Join("..", "..", "examples", "agent", "fix_three_ways.py"),
				"--qt", filepath.Join(bin, "qt"), "--socket", sock, "--root", root)
			t.Logf("%v, exit %d:\n%s", time.Since(start).Round(time.Millisecond), code, out)
			if !sawPrompt || code != tc.code {
				t.Fatalf("prompt seen=%v exit=%d, want exit %d", sawPrompt, code, tc.code)
			}
			for _, want := range []string{"tests before any fix: exit 1", "PASS  average the two middles", "fail  average the two upper middles", "fail  integer-divide the sum", "modified /work/stats.py"} {
				if !strings.Contains(out, want) {
					t.Errorf("output lacks %q", want)
				}
			}
			got, err := os.ReadFile(filepath.Join(root, "fixed", "stats.py"))
			if tc.kept != (err == nil) || (tc.kept && !bytes.Contains(got, []byte("s[n // 2 - 1] + s[n // 2]) / 2"))) {
				t.Errorf("kept file %q, %v", got, err)
			}
		})
	}

	// Every sandbox the agent made is gone, and so is everything on disk.
	conn, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ls, err := qtdv1.NewSandboxServiceClient(conn).List(context.Background(), &qtdv1.ListRequest{})
	if err != nil || len(ls.GetSandboxes()) != 0 {
		t.Errorf("left behind: %v %v", ls.GetSandboxes(), err)
	}
	if left, _ := os.ReadDir(filepath.Join(data, "qtd", "sandboxes")); len(left) != 0 {
		t.Errorf("sandbox dirs left: %v", left)
	}
}

// runOnPTY runs argv with a new pseudo-terminal as its controlling terminal (where qt asks the
// human) and types answer once the [y/N] question appears, after calling beforeAnswer.
func runOnPTY(t *testing.T, answer string, beforeAnswer func(), argv ...string) (string, int, bool) {
	t.Helper()
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ptmx.Close() }()
	if err := unix.IoctlSetPointerInt(int(ptmx.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(ptmx.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	pts, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = pts, pts, pts
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = pts.Close()
	var mu sync.Mutex
	var out bytes.Buffer
	prompted := false
	read := make(chan struct{})
	go func() {
		defer close(read)
		buf := make([]byte, 4096)
		for {
			k, err := ptmx.Read(buf)
			mu.Lock()
			out.Write(buf[:k])
			if !prompted && strings.Contains(out.String(), "[y/N]") {
				prompted = true
				beforeAnswer()
				_, _ = io.WriteString(ptmx, answer+"\n")
			}
			mu.Unlock()
			if err != nil { // EIO once the last process on the terminal exits
				return
			}
		}
	}()
	timer := time.AfterFunc(10*time.Minute, func() { _ = cmd.Process.Kill() })
	defer timer.Stop()
	err = cmd.Wait()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	select {
	case <-read:
	case <-time.After(5 * time.Second):
	}
	mu.Lock()
	defer mu.Unlock()
	return strings.ReplaceAll(out.String(), "\r\n", "\n"), code, prompted
}
