package cmd

import (
	"fmt"
	"os"

	"github.com/loudmumble/aegis/internal/mcp"
	"github.com/spf13/cobra"
)

var mcpCmd = &cobra.Command{
	Use:   "mcp",
	Short: "Start MCP stdio server for agentic control",
	Long: `Start the MCP (Model Context Protocol) JSON-RPC server on stdio.

Available tools:
  analyze  — Analyze a pcap/pcapng file (pcap_path) or a synthetic pattern;
             read-only (no alert logs written); skip_llm defaults to true
  generate — Generate synthetic traffic; writes a pcap only if output is set
  rules    — List built-in and custom detection rules`,
	RunE: func(cmd *cobra.Command, args []string) error {
		fmt.Fprintln(os.Stderr, "aegis MCP server starting on stdio...")
		return mcp.RunStdio()
	},
}

func init() {
	rootCmd.AddCommand(mcpCmd)
}
