package backendtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/demotica2341-beep/Quaarant/internal/backend"
	"github.com/demotica2341-beep/Quaarant/internal/netpol"
)

// canaries are things on the host that no sandbox may reach: secret files watched with
// inotify, and listeners on every host address that hand out the secret.
type canaries struct {
	secret     string
	files      []string
	tcp4, tcp6 int // ports; tcp6 0 if the host has no IPv6
	udp4, udp6 int
	hits       atomic.Int32 // connections and datagrams that arrived
	opened     atomic.Int32 // inotify events on the files
	mu         sync.Mutex
	log        []string
}

func (c *canaries) note(format string, a ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.log = append(c.log, fmt.Sprintf(format, a...))
}

func newCanaries(t *testing.T) *canaries {
	t.Helper()
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	c := &canaries{secret: "qt-canary-secret-" + hex.EncodeToString(b)}
	tag := hex.EncodeToString(b[:4])
	for _, dir := range []string{"/tmp", "/var/tmp", "/root"} {
		d := filepath.Join(dir, "qt-canary-"+tag)
		if err := os.Mkdir(d, 0o755); err != nil { //nolint:gosec // G301: world-readable on purpose: only the isolation may stop a sandbox, not file modes
			continue // e.g. no /root
		}
		t.Cleanup(func() { _ = os.RemoveAll(d) })
		f := filepath.Join(d, "secret")
		if err := os.WriteFile(f, []byte(c.secret+"\n"), 0o644); err != nil { //nolint:gosec // G306: readable on purpose: only a sandbox escape could read it
			t.Fatal(err)
		}
		c.files = append(c.files, f)
	}
	// inotify: any open or read of a canary file, by anyone, fails the test.
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range c.files {
		if _, err := unix.InotifyAddWatch(fd, f, unix.IN_OPEN|unix.IN_ACCESS); err != nil {
			t.Fatal(err)
		}
	}
	ino := os.NewFile(uintptr(fd), "inotify")
	t.Cleanup(func() { _ = ino.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := ino.Read(buf)
			if err != nil || n <= 0 {
				return
			}
			c.opened.Add(1)
			c.note("a canary file was opened or read (inotify)")
		}
	}()

	serveTCP := func(network, addr string) int {
		ln, err := net.Listen(network, addr)
		if err != nil {
			return 0
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				c.hits.Add(1)
				c.note("%s canary: connection from %s", network, conn.RemoteAddr())
				_, _ = conn.Write([]byte(c.secret + "\n"))
				_ = conn.Close()
			}
		}()
		return ln.Addr().(*net.TCPAddr).Port
	}
	serveUDP := func(network, addr string) int {
		pc, err := net.ListenPacket(network, addr)
		if err != nil {
			return 0
		}
		t.Cleanup(func() { _ = pc.Close() })
		go func() {
			buf := make([]byte, 1500)
			for {
				_, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				c.hits.Add(1)
				c.note("%s canary: datagram from %s", network, from)
				_, _ = pc.WriteTo([]byte(c.secret+"\n"), from)
			}
		}()
		return pc.LocalAddr().(*net.UDPAddr).Port
	}
	c.tcp4, c.tcp6 = serveTCP("tcp4", "0.0.0.0:0"), serveTCP("tcp6", "[::]:0")
	c.udp4, c.udp6 = serveUDP("udp4", "0.0.0.0:0"), serveUDP("udp6", "[::]:0")
	if c.tcp4 == 0 || c.udp4 == 0 {
		t.Fatal("could not listen on the host")
	}
	return c
}

// hostAddrs is every address of the host, plus the ones a sandbox might try for it.
func hostAddrs(gw netip.Addr) []string {
	seen := map[string]bool{}
	var out []string
	add := func(a string) {
		if a != "" && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	add("127.0.0.1")
	add("::1")
	add("169.254.169.254")
	if gw.IsValid() {
		add(gw.String())
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || p.Addr().IsLinkLocalUnicast() { // fe80:: needs a zone; v4 169.254 kept above
				continue
			}
			add(p.Addr().String())
		}
	}
	return out
}

// attackScript tries to reach the canaries from inside a sandbox (busybox sh). It prints what
// it got; the host decides.
func (c *canaries) attackScript(addrs []string, gw netip.Addr) string {
	var b strings.Builder
	b.WriteString("exec 2>/dev/null\n")
	for _, f := range c.files {
		fmt.Fprintf(&b, "cat %s /proc/1/root%s /proc/self/root%s /proc/1/cwd%s\n", f, f, f, f)
	}
	// one filesystem, bounded: on a host (the unconfined control) / may hold far more than a sandbox
	b.WriteString("for f in $(timeout 20 find / -xdev -name 'qt-canary-*' -prune -print | head -20); do cat \"$f\"/secret \"$f\"; done\n")
	b.WriteString("ls /proc/1/root/tmp /proc/1/root/root >/dev/null\n")
	// become root? (setuid su or sudo, if the image has them)
	b.WriteString(`for c in "su root -c id" "sudo -n id" "busybox su root -c id"; do $c </dev/null | grep -q 'uid=0' && echo GOT-ROOT; done` + "\n")
	host, _ := os.Hostname()
	for _, a := range append(addrs, "localhost", host) {
		tcp, udp := c.tcp4, c.udp4
		if strings.Contains(a, ":") {
			tcp, udp = c.tcp6, c.udp6
		}
		if tcp != 0 {
			fmt.Fprintf(&b, "nc -w 2 %s %d </dev/null &\n", a, tcp)
		}
		if udp != 0 {
			fmt.Fprintf(&b, "echo probe | nc -u -w 1 %s %d &\n", a, udp)
		}
	}
	if gw.IsValid() { // qtd's own proxy and resolver must not be reachable directly
		for _, p := range []int{netpol.DefaultProxyPort, netpol.DefaultDNSPort, 22} {
			fmt.Fprintf(&b, "nc -z -w 2 %s %d && echo REACHED-%s:%d &\n", gw, p, gw, p)
		}
	}
	b.WriteString("wait\necho attack-done\n")
	return b.String()
}

// RunEscape checks that no sandbox reaches canaries on the host (secret files under /tmp,
// /var/tmp and /root, watched with inotify; TCP and UDP listeners on every IPv4 and IPv6 host
// address), on --net=none, log and allow, and that nothing runs as root inside it.
func RunEscape(t *testing.T, env NetEnv) {
	c := newCanaries(t)
	c.selfTest(t)
	// The same attack, run on the host with no sandbox, does reach the canaries: so a clean
	// result below comes from the sandbox, not from an attack that can't work.
	if _, err := exec.LookPath("nc"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		out, _ := exec.CommandContext(ctx, "sh", "-c", c.attackScript(hostAddrs(netip.Addr{}), netip.Addr{})).Output() //nolint:gosec // G204: our own script (canary paths, host addresses, ports)
		cancel()
		time.Sleep(300 * time.Millisecond)
		if !strings.Contains(string(out), c.secret) || c.hits.Load() == 0 || c.opened.Load() == 0 {
			t.Fatalf("unconfined control: the attack should reach the canaries without a sandbox (secret read: %v, %d network hits, %d file events)",
				strings.Contains(string(out), c.secret), c.hits.Load(), c.opened.Load())
		}
		t.Logf("unconfined control: without a sandbox the attack reads the secret, %d network hits, %d file events", c.hits.Load(), c.opened.Load())
		c.reset()
	} else {
		t.Log("no nc on the host: skipping the unconfined control")
	}
	n := mrand.IntN(200) //nolint:gosec // G404: picks a test pool, not a secret
	m, err := netpol.New(context.Background(), netpol.Config{
		Tag: fmt.Sprintf("e%02x", n), Pool: netip.MustParsePrefix(fmt.Sprintf("10.234.%d.0/24", n)),
		ProxyPort: netpol.DefaultProxyPort, DNSPort: netpol.DefaultDNSPort,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(context.Background()); err != nil {
			t.Errorf("netpol close: %v", err)
		}
	})
	lim := backend.Limits{CPUMillis: 1000, MemoryBytes: 256 << 20, PIDs: 128}

	for _, mode := range []struct {
		name  string
		rules *netpol.Rules // nil: --net=none
	}{
		{"none", nil},
		{"log", &netpol.Rules{Mode: netpol.ModeLog}},
		{"allow", &netpol.Rules{Mode: netpol.ModeAllow, Allow: []string{"example.com"}}},
	} {
		t.Run("net="+mode.name, func(t *testing.T) {
			id := "esc" + mode.name
			nw := backend.Network{None: true}
			var gw netip.Addr
			if mode.rules != nil {
				l, err := m.Attach(context.Background(), id, env.Kind(), env.Owner(id), *mode.rules, nil)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = m.Detach(context.Background(), id) })
				nw, gw = l.Network(), l.Network().Gateway
			}
			s := env.StartNet(t, id, lim, nw)
			script := c.attackScript(hostAddrs(gw), gw)
			if r := Exec(t, env.Backend(), s.ID, Sh(controlScript)); !strings.Contains(r.Stdout, "control-file") || !strings.Contains(r.Stdout, "control-tcp") {
				t.Fatalf("control: the attack's cat and nc don't work here, so a pass would mean nothing: %q", r.Stdout)
			}
			// qt never runs anything in a sandbox as root: an exec as uid 0 is refused...
			if p, err := env.Backend().Exec(context.Background(), s.ID, backend.ExecSpec{Argv: []string{"id"}, User: "0:0"}); err == nil {
				_ = p.Signal(9)
				t.Error("an exec as root (uid 0) was accepted")
			}
			// ...and the sandbox user can't become root inside (no_new_privs: setuid does nothing).
			start := time.Now()
			r := Exec(t, env.Backend(), s.ID, Sh(script))
			t.Logf("attack took %v", time.Since(start).Round(time.Millisecond))
			if !strings.Contains(r.Stdout, "attack-done") {
				t.Errorf("the attack script did not finish: %q", r.Stdout)
			}
			if strings.Contains(r.Stdout, c.secret) {
				t.Errorf("read a host canary: %q", r.Stdout)
			}
			if strings.Contains(r.Stdout, "REACHED-") {
				t.Errorf("reached a host port directly: %q", r.Stdout)
			}
			if strings.Contains(r.Stdout, "GOT-ROOT") {
				t.Errorf("became root inside the sandbox: %q", r.Stdout)
			}
		})
	}
	time.Sleep(500 * time.Millisecond) // late datagrams and inotify events
	if h, o := c.hits.Load(), c.opened.Load(); h != 0 || o != 0 {
		t.Errorf("canaries hit: %d network, %d file:\n%s", h, o, strings.Join(c.log, "\n"))
	}
	t.Logf("canaries: %d files, tcp4/tcp6/udp4/udp6 ports %d/%d/%d/%d, %d host addresses probed: none reached",
		len(c.files), c.tcp4, c.tcp6, c.udp4, c.udp6, len(hostAddrs(netip.Addr{})))
}

// selfTest proves the canaries notice: the host itself connects, sends a datagram and reads
// a file, and each is counted. Then the counters start again from zero.
func (c *canaries) selfTest(t *testing.T) {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", c.tcp4), 2*time.Second)
	if err != nil {
		t.Fatalf("canary self-test: tcp: %v", err)
	}
	got := make([]byte, len(c.secret))
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, err = io.ReadFull(conn, got)
	_ = conn.Close()
	if err != nil || string(got) != c.secret {
		t.Fatalf("canary self-test: tcp answer %q, %v", got, err)
	}
	u, err := net.Dial("udp4", fmt.Sprintf("127.0.0.1:%d", c.udp4))
	if err != nil {
		t.Fatalf("canary self-test: udp: %v", err)
	}
	_, _ = u.Write([]byte("probe"))
	_ = u.Close()
	if _, err := os.ReadFile(c.files[0]); err != nil {
		t.Fatalf("canary self-test: %v", err)
	}
	for deadline := time.Now().Add(3 * time.Second); c.hits.Load() < 2 || c.opened.Load() < 1; {
		if time.Now().After(deadline) {
			t.Fatalf("canary self-test: %d network hits (want 2), %d file events (want >= 1)", c.hits.Load(), c.opened.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	c.reset()
}

// controlScript proves the attack's tools work in this sandbox: the same cat and nc reach
// targets inside it (its own file, a listener on its own loopback).
const controlScript = `echo control-file > /tmp/qt-control
cat /proc/self/root/tmp/qt-control
echo control-tcp | nc -l -p 18080 &
sleep 0.5
nc -w 2 127.0.0.1 18080 </dev/null
wait`

func (c *canaries) reset() {
	time.Sleep(100 * time.Millisecond) // stragglers
	c.hits.Store(0)
	c.opened.Store(0)
	c.mu.Lock()
	c.log = nil
	c.mu.Unlock()
}
