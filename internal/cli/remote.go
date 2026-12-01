package cli

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/demotica2341-beep/Quaarant/internal/remote"
)

func newRemoteCommand(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "remote",
		Short: "Manage remote qtd hosts (use one with --host NAME)",
		Long: "A remote is a qtd on another machine started with --listen. The connection is TLS 1.3\n" +
			"with a certificate on both ends and no certificate authority: qt pins the server's key\n" +
			"when you add it, and the server lets in only the client keys it was told to allow.",
	}
	cmd.AddCommand(newRemoteAddCommand(g), newRemoteLsCommand(g), newRemoteRmCommand(g))
	return cmd
}

func newRemoteAddCommand(g *globals) *cobra.Command {
	var (
		fingerprint string
		yes         bool
	)
	cmd := &cobra.Command{
		Use:   "add NAME HOST[:PORT]",
		Short: "Add a remote qtd and pin its certificate",
		Long: "add connects to HOST (port 7443 unless given), shows the server's fingerprint and pins\n" +
			"it. Check it against `sudo qtd remote fingerprint` on that machine, or pass it with\n" +
			"--fingerprint. Then allow this client there with the command add prints.",
		Example: "  qt remote add home-pc 192.168.1.20\n  qt --host home-pc run alpine -- uname -a",
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, addr := args[0], remote.NormalizeAddr(args[1])
			if err := remote.ValidName(name); err != nil {
				return err
			}
			cfg := g.config()
			id, err := cfg.Identity()
			if err != nil {
				return err
			}
			mine, err := remote.IdentityFingerprint(id)
			if err != nil {
				return err
			}
			got, err := remote.Probe(addr, id, 10*time.Second)
			if err != nil {
				return fmt.Errorf("%w\n(is qtd running there with --listen %s?)", err, addr[strings.LastIndex(addr, ":"):])
			}
			out := cmd.OutOrStdout()
			switch {
			case fingerprint != "":
				want, err := remote.ParseFingerprint(fingerprint)
				if err != nil {
					return err
				}
				if want != got {
					return fmt.Errorf("%s answered with %s, not %s: not adding it (wrong host, or someone in between)", addr, got, want)
				}
			case yes:
				fmt.Fprintf(out, "%s's fingerprint: %s (trusted on first use)\n", addr, got)
			default:
				fmt.Fprintf(out, "%s's fingerprint is\n  %s\nCompare it with `sudo qtd remote fingerprint` on that machine.\n", addr, got)
				if !isTerminal(cmd.InOrStdin()) {
					return fmt.Errorf("not a terminal: pass --fingerprint %s if it matches", got)
				}
				fmt.Fprint(out, "Does it match? [y/N] ")
				line, _ := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
				if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
					return fmt.Errorf("not added")
				}
			}
			if err := cfg.Add(remote.Remote{Name: name, Addr: addr, Fingerprint: got}); err != nil {
				return err
			}
			fmt.Fprintf(out, "Added %s (%s).\nOn that machine, allow this client:\n  sudo qtd remote allow %s --name %s\nThen: qt --host %s ls   (or export QT_HOST=%s)\n",
				name, addr, mine, clientName(id), name, name)
			return nil
		},
	}
	cmd.Flags().StringVar(&fingerprint, "fingerprint", "", "the server's fingerprint (from `qtd remote fingerprint`): checked, no prompt")
	cmd.Flags().BoolVar(&yes, "yes", false, "trust whatever key the server shows now (first use), without asking")
	return cmd
}

func newRemoteLsCommand(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "ls",
		Short: "List remotes, and this client's fingerprint",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg := g.config()
			rs, err := cfg.Remotes()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tADDRESS\tSERVER FINGERPRINT")
			for _, r := range rs {
				mark := ""
				if r.Name == g.host {
					mark = " *"
				}
				fmt.Fprintf(tw, "%s%s\t%s\t%s\n", r.Name, mark, r.Addr, r.Fingerprint)
			}
			_ = tw.Flush()
			if id, err := cfg.Identity(); err == nil {
				fp, _ := remote.IdentityFingerprint(id)
				fmt.Fprintf(out, "\nthis client: %s\n  (on a remote: sudo qtd remote allow %s --name %s)\n", fp, fp, clientName(id))
			}
			return nil
		},
	}
}

func newRemoteRmCommand(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "rm NAME",
		Short: "Forget a remote (its sandboxes keep running there)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ok, err := g.config().Remove(args[0])
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("no remote called %q", args[0])
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Removed %s.\n", args[0])
			return nil
		},
	}
}

// clientName is a valid --name for this client (its certificate's name, made safe).
func clientName(id tls.Certificate) string { return remote.IdentityName(id) }

func isTerminal(r any) bool {
	f, ok := r.(interface{ Fd() uintptr })
	return ok && term.IsTerminal(int(f.Fd()))
}
