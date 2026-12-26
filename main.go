// Package main implements technitium-mcp, an MCP server and CLI for running and auditing Technitium DNS servers.
package main

import (
	"os"

	"github.com/gookit/color"
	"github.com/katbyte/go-kt/clog"
	"github.com/katbyte/technitium-mcp/cli"
)

func main() {
	if err := cli.Make().Execute(); err != nil {
		clog.Log.Error(color.Sprintf("<red>technitium-mcp:</> %v", err))

		os.Exit(1)
	}

	os.Exit(0)
}
