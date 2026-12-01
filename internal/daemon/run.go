package daemon

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"

	"github.com/demotica2341-beep/Quaarant/internal/backend"
	"github.com/demotica2341-beep/Quaarant/internal/backend/firecracker"
	"github.com/demotica2341-beep/Quaarant/internal/backend/gvisor"
	"github.com/demotica2341-beep/Quaarant/internal/image"
	"github.com/demotica2341-beep/Quaarant/internal/netpol"
	"github.com/demotica2341-beep/Quaarant/internal/version"
)

// Defaults for a system install.
const (
	DefaultSocket  = "/run/quarantine/qtd.sock"
	DefaultDataDir = "/var/lib/quarantine"
	DefaultGroup   = "quarantine"
)

// Listen creates the unix socket (replacing a stale one), sets it to 0660 root:<group>, and
// returns it with the authorizer for its peers. If the group does not exist only root (and
// the daemon's own uid) may connect.
func Listen(socket, group string, log *slog.Logger) (net.Listener, Authorizer, error) {
	if err := os.MkdirAll(filepath.Dir(socket), 0o755); err != nil { //nolint:gosec // G301: group members must reach the socket inside
		return nil, nil, fmt.Errorf("create socket dir: %w", err)
	}
	if fi, err := os.Lstat(socket); err == nil {
		if fi.Mode()&fs.ModeSocket == 0 {
			return nil, nil, fmt.Errorf("%s exists and is not a socket", socket)
		}
		if err := os.Remove(socket); err != nil {
			return nil, nil, fmt.Errorf("remove stale socket: %w", err)
		}
	}
	lis, err := net.Listen("unix", socket)
	if err != nil {
		return nil, nil, fmt.Errorf("listen on %s: %w", socket, err)
	}
	if ul, ok := lis.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(true)
	}
	mode := os.FileMode(0o600)
	var gid uint32
	haveGroup := false
	if g, err := user.LookupGroup(group); err == nil {
		if n, err := strconv.ParseUint(g.Gid, 10, 32); err == nil {
			gid, haveGroup, mode = uint32(n), true, 0o660
			if err := os.Chown(socket, -1, int(n)); err != nil {
				_ = lis.Close()
				return nil, nil, fmt.Errorf("chown socket: %w", err)
			}
		}
	} else {
		log.Warn("group not found; only root may use qtd", "group", group)
	}
	if err := os.Chmod(socket, mode); err != nil {
		_ = lis.Close()
		return nil, nil, fmt.Errorf("chmod socket: %w", err)
	}
	return lis, GroupAuthorizer(gid, haveGroup, uint32(os.Geteuid())), nil //nolint:gosec // G115: euid fits
}

// Serve runs the gRPC server on lis until ctx is done.
func Serve(ctx context.Context, lis net.Listener, svc *Service, authorize Authorizer) error {
	g := grpc.NewServer(grpc.Creds(PeerCredentials(authorize)), grpc.MaxRecvMsgSize(4<<20))
	svc.Register(g)
	return serveUntil(ctx, g, lis)
}

// serveUntil serves g on lis until ctx ends, then stops gracefully (10 s at most).
func serveUntil(ctx context.Context, g *grpc.Server, lis net.Listener) error {
	errc := make(chan error, 1)
	go func() { errc <- g.Serve(lis) }()
	select {
	case err := <-errc:
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
	}
	stopped := make(chan struct{})
	go func() { g.GracefulStop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		g.Stop()
	}
	return nil
}

// Main is qtd's entry point; it returns the process exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "remote" {
		return remoteMain(args[1:], stdout, stderr)
	}
	fl := flag.NewFlagSet("qtd", flag.ContinueOnError)
	fl.SetOutput(stderr)
	var (
		showVersion  = fl.Bool("version", false, "print version and exit")
		socket       = fl.String("socket", DefaultSocket, "unix socket to listen on")
		dataDir      = fl.String("data-dir", DefaultDataDir, "data directory (images, sandboxes)")
		group        = fl.String("group", DefaultGroup, "group whose members may use qtd")
		runsc        = fl.String("runsc", "runsc", "runsc binary")
		runscRoot    = fl.String("runsc-root", "/run/quarantine/runsc", "runsc state directory")
		agent        = fl.String("agent", "", "static qt-agent binary (default: next to qtd, then /usr/local/lib/quarantine/qt-agent)")
		cgroupParent = fl.String("cgroup-parent", "/quarantine", "cgroup v2 parent for sandboxes")
		fc           = fl.String("firecracker", "firecracker", "firecracker binary (vm isolation)")
		jailer       = fl.String("jailer", "jailer", "firecracker jailer binary")
		vmKernel     = fl.String("vm-kernel", "/usr/local/lib/quarantine/vmlinux", "guest kernel for vm isolation (scripts/build-kernel.sh)")
		fcState      = fl.String("vm-state", "/run/quarantine/fc", "vm backend state directory")
		netPool      = fl.String("net-pool", netpol.DefaultPool.String(), "IPv4 range for sandbox links (/30 each; must not overlap a host route)")
		listen       = fl.String("listen", "", "also serve over TCP with mutual TLS on this address (e.g. :7443); allow clients with `qtd remote allow`")
		debug        = fl.Bool("debug", false, "debug logging")
	)
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, version.Get().String("qtd"))
		return 0
	}
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))
	cfg := runConfig{
		socket: *socket, dataDir: *dataDir, group: *group, runsc: *runsc, runscRoot: *runscRoot, agent: *agent,
		cgroupParent: *cgroupParent, firecracker: *fc, jailer: *jailer, vmKernel: *vmKernel, fcState: *fcState,
		netPool: *netPool, listen: *listen,
	}
	if err := run(log, cfg); err != nil {
		log.Error("qtd failed", "err", err)
		return 1
	}
	return 0
}

type runConfig struct {
	socket, dataDir, group, runsc, runscRoot, agent, cgroupParent string
	firecracker, jailer, vmKernel, fcState, netPool, listen       string
}

func run(log *slog.Logger, c runConfig) error {
	socket, dataDir, group := c.socket, c.dataDir, c.group
	if os.Geteuid() != 0 {
		return errors.New("qtd must run as root (it mounts overlays and manages cgroups)")
	}
	agentPath, err := findAgent(c.agent)
	if err != nil {
		return err
	}
	var backends []backend.Backend
	if path, err := exec.LookPath(c.runsc); err != nil {
		log.Warn("runsc not found; gvisor isolation unavailable", "runsc", c.runsc)
	} else {
		b, err := gvisor.New(gvisor.Config{Runsc: path, StateDir: c.runscRoot, AgentPath: agentPath, CgroupParent: c.cgroupParent, Logger: log})
		if err != nil {
			return fmt.Errorf("gvisor backend: %w", err)
		}
		backends = append(backends, b)
		log.Info("backend ready", "isolation", b.Name(), "runsc", path, "agent", agentPath)
	}
	kvmLate := false
	if b, why := vmBackend(c, agentPath, log); b != nil {
		backends = append(backends, b)
		log.Info("backend ready", "isolation", b.Name(), "kernel", c.vmKernel)
	} else {
		log.Warn("vm isolation unavailable", "reason", why)
		// In WSL2 (and on some hosts) /dev/kvm appears only after qtd has started at boot.
		kvmLate = strings.HasPrefix(why, "/dev/kvm")
	}
	nm, err := netManager(c, log)
	if err != nil {
		return err
	}
	if nm != nil {
		defer nm.Release() // sandboxes keep their links; the next qtd adopts them
	}
	svc, err := New(Options{
		DataDir: dataDir, Backends: backends, Images: image.NewStore(filepath.Join(dataDir, "images")), Net: nm, Logger: log,
	})
	if err != nil {
		return err
	}
	lis, authorize, err := Listen(socket, group, log)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if kvmLate {
		go watchKVM(ctx, c, agentPath, svc, log)
	}
	log.Info("qtd listening", "socket", socket, "data_dir", dataDir, "version", version.Get().Version)
	if c.listen == "" {
		return Serve(ctx, lis, svc, authorize)
	}
	tlsCfg, fp, err := RemoteTLS(dataDir, log)
	if err != nil {
		_ = lis.Close()
		return fmt.Errorf("remote identity: %w", err)
	}
	tcp, err := net.Listen("tcp", c.listen)
	if err != nil {
		_ = lis.Close()
		return fmt.Errorf("listen on %s: %w", c.listen, err)
	}
	log.Info("qtd listening for remote clients (mutual TLS)", "addr", tcp.Addr().String(), "fingerprint", fp)
	errc := make(chan error, 2)
	go func() { errc <- Serve(ctx, lis, svc, authorize) }()
	go func() { errc <- ServeTLS(ctx, tcp, svc, tlsCfg) }()
	err = <-errc
	stop() // one ended: stop the other
	if err2 := <-errc; err == nil {
		err = err2
	}
	return err
}

func findAgent(flagValue string) (string, error) {
	candidates := []string{flagValue}
	if flagValue == "" {
		if exe, err := os.Executable(); err == nil {
			candidates = []string{filepath.Join(filepath.Dir(exe), "qt-agent"), "/usr/local/lib/quarantine/qt-agent"}
		}
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		abs, err := filepath.Abs(c)
		if err != nil {
			continue
		}
		if fi, err := os.Stat(abs); err == nil && fi.Mode().IsRegular() {
			return abs, nil
		}
	}
	return "", fmt.Errorf("qt-agent binary not found (tried %v); build it with `make build-linux` or pass --agent", candidates)
}

// vmBackend returns the Firecracker backend if everything it needs is here, else why not.
func vmBackend(c runConfig, agentPath string, log *slog.Logger) (backend.Backend, string) {
	f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Sprintf("/dev/kvm: %v", err)
	}
	_ = f.Close()
	fc, err := exec.LookPath(c.firecracker)
	if err != nil {
		return nil, "firecracker not found"
	}
	jailer, err := exec.LookPath(c.jailer)
	if err != nil {
		return nil, "jailer not found"
	}
	if _, err := os.Stat(c.vmKernel); err != nil {
		return nil, fmt.Sprintf("guest kernel %s: %v (scripts/build-kernel.sh, then make install)", c.vmKernel, err)
	}
	fc, _ = filepath.Abs(fc)
	jailer, _ = filepath.Abs(jailer)
	b, err := firecracker.New(firecracker.Config{
		Firecracker: fc, Jailer: jailer, Kernel: c.vmKernel, AgentPath: agentPath,
		StateDir: c.fcState, CgroupParent: c.cgroupParent, DataDir: c.dataDir, Logger: log,
	})
	if err != nil {
		return nil, err.Error()
	}
	return b, ""
}

// netManager sets up sandbox networking (--net=log, --net=allow:...). Without iproute2 or
// nftables qtd still runs, with --net=none only.
func netManager(c runConfig, log *slog.Logger) (*netpol.Manager, error) {
	pool, err := netip.ParsePrefix(c.netPool)
	if err != nil {
		return nil, fmt.Errorf("--net-pool: %w", err)
	}
	m, err := netpol.New(context.Background(), netpol.Config{
		Tag: netpol.DefaultTag, Pool: pool, ProxyPort: netpol.DefaultProxyPort, DNSPort: netpol.DefaultDNSPort, Logger: log,
	})
	if err != nil {
		log.Warn("sandbox networking unavailable: only --net=none", "err", err)
		return nil, nil //nolint:nilerr // degraded, not fatal: logged above
	}
	log.Info("sandbox networking ready", "pool", pool)
	return m, nil
}

// watchKVM adds vm isolation once /dev/kvm appears (polling for up to 10 minutes): systemd may
// start qtd before the device exists, as WSL2 does at boot.
func watchKVM(ctx context.Context, c runConfig, agentPath string, svc *Service, log *slog.Logger) {
	for range 300 {
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
		if _, err := os.Stat("/dev/kvm"); err != nil {
			continue
		}
		b, why := vmBackend(c, agentPath, log)
		if b == nil {
			if !strings.HasPrefix(why, "/dev/kvm") {
				log.Warn("vm isolation unavailable", "reason", why)
				return
			}
			continue
		}
		if svc.AddBackend(b) {
			log.Info("backend ready (after /dev/kvm appeared)", "isolation", b.Name(), "kernel", c.vmKernel)
		}
		return
	}
}
