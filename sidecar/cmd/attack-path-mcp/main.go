// Command attack-path-mcp is the packaged attack-path MCP sidecar. It serves MCP over stdio and forwards every tool
// to XSEC Desktop, which owns the attack-path graph.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/xsec-labs/xsec-plugin-attack-path/sidecar/internal/attackpath"
	"github.com/xsec-labs/xsec-plugins/sdk/go/hostsdk"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	endpoint, ok := hostsdk.EndpointFromEnv()
	if !ok {
		return errors.New("attack-path MCP must be started by XSEC Desktop: " + hostsdk.EndpointEnv + " is not set")
	}
	server, err := attackpath.NewServer(endpoint)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "attack_path_mcp.started")
	return server.Run(context.Background(), &mcp.StdioTransport{})
}
