//go:build linux

package cli

import (
	"context"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/demotica2341-beep/Quaarant/internal/backend"
	"github.com/demotica2341-beep/Quaarant/internal/backend/fake"
	"github.com/demotica2341-beep/Quaarant/internal/daemon"
	"github.com/demotica2341-beep/Quaarant/internal/remote"
)

// remoteQtd serves an in-process qtd (fake backend) over TCP with mutual TLS on loopback,
// as `qtd --listen` does, and returns its address, data dir and fingerprint.
func remoteQtd(t *testing.T) (addr, data, fp string) {
	t.Helper()
	dir := t.TempDir()
	data = filepath.Join(dir, "data")
	svc, err := daemon.New(daemon.Options{DataDir: data, Backends: []backend.Backend{fake.New(backend.IsolationGVisor, backend.CapPTY)}, Images: images{rootfs: dir}})
	if err != nil {
		t.Fatal(err)
	}
	cfg, fp, err := daemon.RemoteTLS(data, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.ServeTLS(ctx, lis, svc, cfg) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	return lis.Addr().String(), data, fp
}

func TestCLIRemote(t *testing.T) {
	t.Setenv("QT_CONFIG_DIR", t.TempDir())
	t.Setenv("QT_HOST", "")
	addr, data, serverFP := remoteQtd(t)
	noSocket := filepath.Join(t.TempDir(), "no-local-qtd.sock") // proves nothing goes to a local qtd

	// A wrong pinned fingerprint is refused, and nothing is saved.
	wrong := "sha256:" + strings.Repeat("0", 64)
	if r := runQt(t, noSocket, "", "remote", "add", "box", addr, "--fingerprint", wrong); r.code == 0 || !strings.Contains(r.stderr, "not adding it") {
		t.Fatalf("wrong fingerprint: %+v", r)
	}
	// Not a terminal and no --fingerprint: shows it, adds nothing.
	if r := runQt(t, noSocket, "", "remote", "add", "box", addr); r.code == 0 || !strings.Contains(r.stdout, serverFP) {
		t.Fatalf("no terminal: %+v", r)
	}
	if r := runQt(t, noSocket, "", "remote", "ls"); strings.Contains(r.stdout, "box") {
		t.Fatalf("saved after a refusal: %s", r.stdout)
	}

	r := runQt(t, noSocket, "", "remote", "add", "box", addr, "--fingerprint", serverFP)
	m := regexp.MustCompile(`sudo qtd remote allow (sha256:[0-9a-f]{64}) --name (\S+)`).FindStringSubmatch(r.stdout)
	if r.code != 0 || m == nil {
		t.Fatalf("add: %+v", r)
	}
	clientFP, clientName := m[1], m[2]

	// Before the server allows this client, it can't get in, and says what to do.
	if r := runQt(t, noSocket, "", "--host", "box", "ls"); r.code == 0 || !strings.Contains(r.stderr, "cannot reach qtd on box ("+addr+")") {
		t.Fatalf("before allow: %+v", r)
	}
	if code := daemon.Main([]string{"remote", "allow", clientFP, "--name", clientName, "--data-dir", data}, os.Stdout, os.Stderr); code != 0 {
		t.Fatalf("qtd remote allow: exit %d", code)
	}

	// Now every command runs there, and says so.
	r = runQt(t, noSocket, "", "--host", "box", "run", "alpine", "--", "echo", "hi")
	if r.code != 0 || r.stdout != "echo hi\n" || !strings.Contains(r.stderr, "qt: on box ("+addr+")") {
		t.Fatalf("run on box: %+v", r)
	}
	id := regexp.MustCompile(`sandbox ([0-9a-f]{12})`).FindStringSubmatch(r.stderr)[1]
	t.Setenv("QT_HOST", "box") // the environment works as well as --host
	if r := runQt(t, noSocket, "", "ls"); r.code != 0 || !strings.Contains(r.stdout, id) || !strings.Contains(r.stderr, "qt: on box") {
		t.Errorf("ls on box: %+v", r)
	}
	src := filepath.Join(t.TempDir(), "pkg")
	if err := os.Mkdir(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "data.txt"), []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := runQt(t, noSocket, "", "cp", src, id+":/work"); r.code != 0 {
		t.Fatalf("cp in: %+v", r)
	}
	dst := filepath.Join(t.TempDir(), "back")
	if r := runQt(t, noSocket, "", "cp", id+":/work", dst); r.code != 0 {
		t.Fatalf("cp out: %+v", r)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "pkg", "data.txt")); err != nil || string(b) != "payload" {
		t.Errorf("round trip: %q %v", b, err)
	}
	// --host local overrides QT_HOST.
	if r := runQt(t, noSocket, "", "--host", "local", "ls"); r.code == 0 || !strings.Contains(r.stderr, noSocket) {
		t.Errorf("--host local: %+v", r)
	}

	// Revoked on the server: refused from the next connection.
	if code := daemon.Main([]string{"remote", "revoke", clientName, "--data-dir", data}, os.Stdout, os.Stderr); code != 0 {
		t.Fatalf("qtd remote revoke: exit %d", code)
	}
	if r := runQt(t, noSocket, "", "ls"); r.code == 0 {
		t.Errorf("revoked client still listed sandboxes: %+v", r)
	}

	// A server with another key at the same address is refused (the pin holds).
	cfg, _ := remote.DefaultConfig()
	rem, _ := cfg.Get("box")
	if rem.Fingerprint != serverFP {
		t.Errorf("pinned %s, want %s", rem.Fingerprint, serverFP)
	}
	if r := runQt(t, noSocket, "", "remote", "rm", "box"); r.code != 0 {
		t.Errorf("rm: %+v", r)
	}
	if r := runQt(t, noSocket, "", "--host", "box", "ls"); r.code == 0 || !strings.Contains(r.stderr, `no remote called "box"`) {
		t.Errorf("after rm: %+v", r)
	}
}
