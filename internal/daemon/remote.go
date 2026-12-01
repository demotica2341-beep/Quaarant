package daemon

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/demotica2341-beep/Quaarant/internal/remote"
)

// remoteDir holds qtd's remote identity and its allowed clients.
func remoteDir(dataDir string) string { return filepath.Join(dataDir, "remote") }

// RemoteTLS loads (or creates) qtd's identity and returns the TLS config for --listen with
// its fingerprint.
func RemoteTLS(dataDir string, log *slog.Logger) (*tls.Config, string, error) {
	host, _ := os.Hostname()
	id, err := remote.LoadOrCreate(filepath.Join(remoteDir(dataDir), "identity"), "qtd@"+host)
	if err != nil {
		return nil, "", err
	}
	fp, err := remote.IdentityFingerprint(id)
	if err != nil {
		return nil, "", err
	}
	clients := remote.OpenClients(filepath.Join(remoteDir(dataDir), "clients.json"))
	cfg := remote.ServerConfig(id, clients, func(c remote.Client) {
		if log != nil {
			log.Info("remote client connected", "client", c.Name, "fingerprint", c.Fingerprint)
		}
	})
	return cfg, fp, nil
}

// ServeTLS serves the API on a TCP listener to clients with an allowed certificate.
func ServeTLS(ctx context.Context, lis net.Listener, svc *Service, cfg *tls.Config) error {
	g := grpc.NewServer(grpc.Creds(credentials.NewTLS(cfg)), grpc.MaxRecvMsgSize(4<<20),
		grpc.ConnectionTimeout(10*time.Second)) // the handshake, for anyone on the network
	svc.Register(g)
	return serveUntil(ctx, g, lis)
}

// remoteMain is `qtd remote ...`: qtd's identity and the clients allowed to use --listen.
func remoteMain(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("qtd remote", flag.ContinueOnError)
	fl.SetOutput(stderr)
	dataDir := fl.String("data-dir", DefaultDataDir, "data directory")
	name := fl.String("name", "", "allow: the client's name (e.g. alice@laptop)")
	fl.Usage = func() {
		fmt.Fprint(stderr, `usage: qtd remote COMMAND [--data-dir DIR]

  fingerprint                 print this qtd's fingerprint (compare it with qt remote add)
  allow FINGERPRINT --name N  let the client with this fingerprint use qtd --listen
  revoke NAME|FINGERPRINT     stop letting it (new connections are refused at once)
  ls                          list allowed clients
`)
	}
	if len(args) == 0 {
		fl.Usage()
		return 2
	}
	cmd, rest := args[0], args[1:]
	// flags may come after the positional argument: qtd remote allow FP --name N
	var pos []string
	for len(rest) > 0 {
		if err := fl.Parse(rest); err != nil {
			return 2
		}
		if fl.NArg() == 0 {
			break
		}
		pos, rest = append(pos, fl.Arg(0)), fl.Args()[1:]
	}
	clients := remote.OpenClients(filepath.Join(remoteDir(*dataDir), "clients.json"))
	fail := func(err error) int { fmt.Fprintln(stderr, "qtd remote:", err); return 1 }
	switch {
	case cmd == "fingerprint" && len(pos) == 0:
		_, fp, err := RemoteTLS(*dataDir, nil)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, fp)
	case cmd == "allow" && len(pos) == 1:
		if *name == "" {
			return fail(fmt.Errorf("allow needs --name (who is this client?)"))
		}
		if err := clients.Allow(*name, pos[0]); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "allowed %s\n", *name)
	case cmd == "revoke" && len(pos) == 1:
		ok, err := clients.Revoke(pos[0])
		if err != nil {
			return fail(err)
		}
		if !ok {
			return fail(fmt.Errorf("no allowed client %q", pos[0]))
		}
		fmt.Fprintf(stdout, "revoked %s\n", pos[0])
	case cmd == "ls" && len(pos) == 0:
		list, err := clients.List()
		if err != nil {
			return fail(err)
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tFINGERPRINT\tADDED")
		for _, c := range list {
			fmt.Fprintf(tw, "%s\t%s\t%s\n", c.Name, c.Fingerprint, c.Added.Format(time.DateOnly))
		}
		_ = tw.Flush()
	default:
		fmt.Fprintf(stderr, "qtd remote: bad command %q\n", strings.Join(args, " "))
		fl.Usage()
		return 2
	}
	return 0
}
