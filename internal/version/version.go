// Package version holds the single Aegis version string.
package version

// Version is the Aegis release version, shared by the CLI, API and MCP server.
// Releases set it with -ldflags "-X github.com/loudmumble/aegis/internal/version.Version=...".
var Version = "0.5.0"
