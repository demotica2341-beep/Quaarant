package cli

import (
	"log/slog"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/demotica2341-beep/Quaarant/internal/mcp"
	"github.com/demotica2341-beep/Quaarant/internal/report"
	"github.com/demotica2341-beep/Quaarant/internal/version"
)

func newMCPCommand(g *globals) *cobra.Command {
	var (
		root  string
		noTTY bool
	)
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Serve qt to an AI agent as MCP tools (stdio)",
		Long: "mcp is an MCP server on stdin/stdout. Its tools create sandboxes, run commands, write and\n" +
			"read files, diff, fork, report on and destroy sandboxes, through qtd as you. Output from a\n" +
			"sandbox goes back to the agent marked as untrusted. sandbox_export, the only tool that\n" +
			"writes to this machine, writes under --root and only after you approve it: through the\n" +
			"client's MCP elicitation, or else on this terminal.",
		Example: `  claude mcp add qt -- qt mcp --root ~/scratch
  {"mcpServers": {"qt": {"command": "qt", "args": ["mcp", "--root", "/home/me/scratch"]}}}`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, closer, err := g.client()
			if err != nil {
				return err
			}
			defer func() { _ = closer.Close() }()
			if root == "" {
				if root, err = os.Getwd(); err != nil {
					return err
				}
			}
			if root, err = filepath.Abs(root); err != nil {
				return err
			}
			t := &mcp.Tools{Client: c, Root: root, Version: version.Get().Version}
			if !noTTY {
				t.TTY = mcp.TTYApprover()
			}
			if os.Getenv("ANTHROPIC_API_KEY") != "" || os.Getenv("ANTHROPIC_AUTH_TOKEN") != "" {
				t.Analyzer = report.NewClaude("")
			}
			log := slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), nil))
			return mcp.NewServer(t, log).Serve(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&root, "root", "", "host directory sandbox_export may write under (default: the current directory)")
	cmd.Flags().BoolVar(&noTTY, "no-tty-approval", false, "never ask on the terminal: exports need a client with MCP elicitation")
	return cmd
}
