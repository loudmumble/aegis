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
  analyze  — Analyze synthetic flows for agentic traffic patterns
  generate — Generate synthetic network flow data
  rules    — List all detection rules`,
	RunE: func(cmd *cobra.Command, args []string) error {
		fmt.Fprintln(os.Stderr, "aegis MCP server starting on stdio...")
		return mcp.RunStdio()
	},
}

func init() {
	rootCmd.AddCommand(mcpCmd)
}
