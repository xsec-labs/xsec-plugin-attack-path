package attackpath

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/xsec-labs/xsec-plugins/sdk/go/hostsdk"
)

type hostCall struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	handle string
}

// connect runs the MCP server against a Host that answers with reply, and returns a client session.
func connect(t *testing.T, reply func(hostCall) string) *mcp.ClientSession {
	t.Helper()
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := hostCall{handle: strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")}
		if err := json.NewDecoder(r.Body).Decode(&call); err != nil {
			t.Error(err)
		}
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,`+reply(call)+`}`)
	}))
	t.Cleanup(host.Close)
	server, err := NewServer(host.URL + "/plugin-host-rpc")
	if err != nil {
		t.Fatal(err)
	}
	clientSide, serverSide := mcp.NewInMemoryTransports()
	if _, err := server.Connect(t.Context(), serverSide, nil); err != nil {
		t.Fatal(err)
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(t.Context(), clientSide, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

func callTool(t *testing.T, session *mcp.ClientSession, name string, args any) (string, bool) {
	t.Helper()
	result, err := session.CallTool(context.WithoutCancel(t.Context()), &mcp.CallToolParams{
		Meta: mcp.Meta{hostsdk.ContextHandleMetaKey: "handle-1"}, Name: name, Arguments: args,
	})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return result.Content[0].(*mcp.TextContent).Text, result.IsError
}

func TestEveryToolForwardsToItsHostMethod(t *testing.T) {
	want := map[string]string{
		"attack_path_node_create":    "host.tasktree.nodes.create",
		"attack_path_node_update":    "host.tasktree.nodes.update",
		"attack_path_node_get":       "host.tasktree.nodes.get",
		"attack_path_node_delete":    "host.tasktree.nodes.delete",
		"attack_path_list":           "host.tasktree.nodes.list",
		"attack_path_finding_add":    "host.tasktree.findings.add",
		"attack_path_finding_delete": "host.tasktree.findings.delete",
		"attack_path_findings_list":  "host.tasktree.findings.list",
		"attack_path_edge_create":    "host.tasktree.edges.create",
		"attack_path_edge_delete":    "host.tasktree.edges.delete",
		"attack_path_edge_list":      "host.tasktree.edges.list",
	}
	var calls []hostCall
	session := connect(t, func(c hostCall) string {
		calls = append(calls, c)
		return `"result":{"revision":7,"item":{"id":"n1"}}`
	})
	listed, err := session.ListTools(t.Context(), nil)
	if err != nil || len(listed.Tools) != len(want) {
		t.Fatalf("listed %d tools, %v; want %d", len(listed.Tools), err, len(want))
	}
	for name, method := range want {
		calls = nil
		if text, failed := callTool(t, session, name, map[string]any{"nodeId": "n1"}); failed || text != `{"revision":7,"item":{"id":"n1"}}` {
			t.Errorf("%s = %s, failed %v; want the Host's answer unchanged", name, text, failed)
		}
		if len(calls) != 2 || calls[0].Method != "host.context.resolve" || string(calls[0].Params) != fmt.Sprintf(`{"tool":%q}`, name) {
			t.Fatalf("%s made %v; want the allowlist check first", name, calls)
		}
		if got := calls[1]; got.Method != method || string(got.Params) != `{"nodeId":"n1"}` || got.handle != "handle-1" {
			t.Errorf("%s called %s(%s) with handle %q", name, got.Method, got.Params, got.handle)
		}
	}
}

func TestMissingArgumentsReachTheHostAsAnEmptyObject(t *testing.T) {
	var params string
	session := connect(t, func(c hostCall) string {
		params = string(c.Params)
		return `"result":{"revision":0,"items":[]}`
	})
	if text, failed := callTool(t, session, "attack_path_edge_list", nil); failed || params != "{}" {
		t.Errorf("edge list = %s, failed %v, params %s", text, failed, params)
	}
}

func TestARefusedContextStopsTheCall(t *testing.T) {
	session := connect(t, func(c hostCall) string {
		if c.Method != "host.context.resolve" {
			t.Errorf("%s ran although the Host refused the tool", c.Method)
		}
		return `"error":{"code":-32001,"message":"tool is not allowed"}`
	})
	if text, failed := callTool(t, session, "attack_path_node_create", map[string]any{"title": "x"}); !failed || text != `{"error":"tool is not allowed"}` {
		t.Errorf("refused tool = %s, failed %v", text, failed)
	}
}

func TestTheAgentSeesTheHostsReason(t *testing.T) {
	session := connect(t, func(c hostCall) string {
		if c.Method == "host.context.resolve" {
			return `"result":{}`
		}
		return `"error":{"code":-32009,"message":"attack-path revision conflict: expected 0, current 3"}`
	})
	text, failed := callTool(t, session, "attack_path_node_update", map[string]any{"nodeId": "n1", "expectedRevision": 0})
	if !failed || text != `{"error":"attack-path revision conflict: expected 0, current 3"}` {
		t.Errorf("conflict = %s, failed %v", text, failed)
	}
}
