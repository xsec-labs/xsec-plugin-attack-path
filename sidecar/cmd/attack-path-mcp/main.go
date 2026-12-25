// Command attack-path-mcp is the packaged attack-path MCP sidecar. It serves MCP over stdio against the
// store.sqlite under PLUGIN_DATA. When XSEC_HOST_RPC_URL or XSEC_PLUGIN_HOST_RPC_ENDPOINT is set, every call is
// revalidated with the Host via Host SDK v2; otherwise the process runs standalone with its own local scope.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/xsec-labs/xsec-plugin-attack-path/sidecar/internal/attackpath"
	"github.com/xsec-labs/xsec-plugin-attack-path/sidecar/internal/mcpsdk"
	"github.com/xsec-labs/xsec-plugin-attack-path/sidecar/pkg/hostsdk"
)

const pluginDataEnv = "PLUGIN_DATA"

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	dataDir, err := pluginDataDir()
	if err != nil {
		return err
	}
	resolver, err := contextResolver()
	if err != nil {
		return err
	}
	ctx := context.Background()
	store, err := attackpath.Open(ctx, dataDir)
	if err != nil {
		return err
	}
	defer store.Close()
	fmt.Fprintf(os.Stderr, "attack_path_mcp.started mode=%s\n", resolver.ModeName())
	return attackpath.NewServer(store, resolver).Run(ctx, &mcpsdk.StdioTransport{})
}

func pluginDataDir() (string, error) {
	value, ok := os.LookupEnv(pluginDataEnv)
	if !ok {
		return "", errors.New("PLUGIN_DATA is required for attack-path MCP")
	}
	if value == "" {
		return "", errors.New("PLUGIN_DATA cannot be empty")
	}
	return value, nil
}

func contextResolver() (attackpath.ContextResolver, error) {
	endpoint, ok := hostRPCEndpoint()
	if !ok {
		return attackpath.StandaloneResolver(), nil
	}
	host, err := attackpath.NewHostClient(endpoint)
	if err != nil {
		return attackpath.ContextResolver{}, err
	}
	return attackpath.EmbeddedResolver(host), nil
}

func hostRPCEndpoint() (string, bool) {
	if value, ok := os.LookupEnv(hostsdk.EnvRPCURL); ok {
		return strings.TrimSpace(value), true
	}
	if value, ok := os.LookupEnv(hostsdk.EnvLegacyRPCEndpoint); ok {
		return strings.TrimSpace(value), true
	}
	return "", false
}
