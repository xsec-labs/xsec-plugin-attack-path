package attackpath

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/xsec-labs/xsec-plugin-attack-path/sidecar/pkg/hostsdk"
)

const (
	// ControlMethod is the custom JSON-RPC method the Host uses to apply one control operation.
	ControlMethod = "xsec/attack-path/control"

	// contextHandleMetaKey carries the opaque context handle in each request's _meta.
	contextHandleMetaKey = hostsdk.ContextHandleMetaKey
	// hostRequestTimeout bounds one Host RPC, so a hung Host cannot block a call indefinitely.
	hostRequestTimeout = 60 * time.Second
)

// childTools are the only tools a subagent context may call. Every other tool is parent-only.
var childTools = []string{
	"attack_path_node_update",
	"attack_path_node_get",
	"attack_path_list",
	"attack_path_finding_add",
	"attack_path_findings_list",
	"attack_path_edge_list",
}

// HostContext is the identity the Host returns for one call: the assignment, lease, role and node it may touch,
// and the tools it may use.
type HostContext struct {
	AssignmentID    string   `json:"assignmentId"`
	ProjectID       *string  `json:"projectId"`
	LeaseGeneration int64    `json:"leaseGeneration"`
	Role            string   `json:"role"`
	SubagentID      *string  `json:"subagentId"`
	NodeID          *string  `json:"nodeId"`
	Scopes          []string `json:"scopes"`
	ArtifactSHA256  *string  `json:"artifactSha256"`
	CapabilityHash  *string  `json:"capabilityHash"`
	AllowedTools    []string `json:"allowedTools"`
}

// HostClient resolves context handles through the Host's loopback /plugin-host-rpc route using Host SDK v2.
type HostClient struct {
	sdk *hostsdk.Client
}

// NewHostClient validates the endpoint and returns a client for it.
func NewHostClient(endpoint string) (*HostClient, error) {
	if err := validateEndpoint(endpoint); err != nil {
		return nil, err
	}
	client, err := hostsdk.New(hostsdk.Config{
		Endpoint: endpoint,
		Timeout:  hostRequestTimeout,
	})
	if err != nil {
		return nil, err
	}
	return &HostClient{sdk: client}, nil
}

// Context resolves handle for one tool (or for the control method) via host.context.resolve and validates the identity
// the Host returns.
func (c *HostClient) Context(ctx context.Context, handle, tool string) (HostContext, error) {
	if strings.TrimSpace(handle) == "" {
		return HostContext{}, errors.New("attack-path MCP requires a context handle")
	}
	resolveTool := tool
	if tool == ControlMethod {
		resolveTool = ""
	}
	resolved, err := c.sdk.ContextResolve(ctx, handle, resolveTool)
	if err != nil {
		var rpcErr *hostsdk.RPCError
		if errors.As(err, &rpcErr) {
			return HostContext{}, fmt.Errorf("attack-path Host RPC context rejected: %s", rpcErr.Message)
		}
		return HostContext{}, fmt.Errorf("request attack-path Host RPC context: %w", err)
	}
	result := fromSDKHostContext(resolved)
	if err := result.validate(tool); err != nil {
		return HostContext{}, err
	}
	return result, nil
}

func fromSDKHostContext(in hostsdk.HostContext) HostContext {
	return HostContext{
		AssignmentID:    in.AssignmentID,
		ProjectID:       optionalString(in.ProjectID),
		LeaseGeneration: in.LeaseGeneration,
		Role:            in.Role,
		SubagentID:      optionalString(in.SubagentID),
		NodeID:          optionalString(in.NodeID),
		Scopes:          in.Scopes,
		ArtifactSHA256:  optionalString(in.ArtifactSHA256),
		CapabilityHash:  optionalString(in.CapabilityHash),
		AllowedTools:    in.AllowedTools,
	}
}

func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	v := value
	return &v
}

// ContextResolver chooses the identity authority for one sidecar process. An embedded process revalidates every
// call with the Host. A standalone process owns one local plugin-data scope and has no Desktop identity.
type ContextResolver struct {
	host *HostClient
}

// EmbeddedResolver resolves every call through the Host.
func EmbeddedResolver(host *HostClient) ContextResolver {
	return ContextResolver{host: host}
}

// StandaloneResolver gives every call the local standalone identity.
func StandaloneResolver() ContextResolver {
	return ContextResolver{}
}

// ModeName is the mode label written to the startup log.
func (r ContextResolver) ModeName() string {
	if r.host == nil {
		return "standalone"
	}
	return "embedded"
}

// Resolve returns the identity for one tool call.
func (r ContextResolver) Resolve(ctx context.Context, handle, tool string) (HostContext, error) {
	if r.host == nil {
		return standaloneContext(), nil
	}
	handle, err := requireHandle(handle)
	if err != nil {
		return HostContext{}, err
	}
	return r.host.Context(ctx, handle, tool)
}

// ResolveControl returns the identity for one control request. Control exists only in embedded mode.
func (r ContextResolver) ResolveControl(ctx context.Context, handle string) (HostContext, error) {
	if r.host == nil {
		return HostContext{}, errors.New("attack-path Host control is unavailable standalone")
	}
	handle, err := requireHandle(handle)
	if err != nil {
		return HostContext{}, err
	}
	return r.host.Context(ctx, handle, ControlMethod)
}

func requireHandle(handle string) (string, error) {
	if strings.TrimSpace(handle) == "" {
		return "", errors.New("attack-path MCP requires an opaque context handle")
	}
	return handle, nil
}

func standaloneContext() HostContext {
	return HostContext{AssignmentID: "standalone", Role: "standalone"}
}

func (c HostContext) validate(tool string) error {
	if strings.TrimSpace(c.AssignmentID) == "" || c.LeaseGeneration < 0 ||
		(c.ProjectID != nil && *c.ProjectID == "") ||
		!nonEmpty(c.ArtifactSHA256) || !nonEmpty(c.CapabilityHash) {
		return errors.New("attack-path Host RPC context is incomplete")
	}
	if err := c.validateRole(tool); err != nil {
		return err
	}
	if tool != ControlMethod && !slices.Contains(c.AllowedTools, tool) {
		return errors.New("attack-path MCP tool is not in the frozen allowlist")
	}
	return nil
}

func (c HostContext) validateRole(tool string) error {
	if c.Role == "parent" {
		if slices.Contains(c.Scopes, "findings:write") {
			return nil
		}
		return errors.New("attack-path parent context requires findings:write")
	}
	if c.Role == "sub" && slices.Contains(childTools, tool) && nonEmpty(c.SubagentID) && nonEmpty(c.NodeID) {
		return nil
	}
	return errors.New("attack-path context role is not authorized for this operation")
}

func nonEmpty(value *string) bool {
	return value != nil && *value != ""
}

// validateEndpoint accepts only the plain loopback /plugin-host-rpc route, with no credentials, query or fragment.
func validateEndpoint(value string) error {
	if !hostsdk.ValidEndpoint(value) {
		return errors.New("attack-path Host RPC endpoint must be the local /plugin-host-rpc route")
	}
	return nil
}
