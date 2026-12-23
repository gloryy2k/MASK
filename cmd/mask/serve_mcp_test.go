package main

import (
	"context"
	"net/http"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/daemon"
)

type bearerRoundTripper struct{ token string }

func (rt bearerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	if rt.token != "" {
		req.Header.Set("Authorization", "Bearer "+rt.token)
	}
	return http.DefaultTransport.RoundTrip(req)
}

func testMCPDaemon(t *testing.T) *daemon.Daemon {
	t.Helper()
	proj := &core.ProjectConfig{
		Name:   "t1",
		Target: core.Target{Package: "com.acme.bank"},
		Scope:  core.Scope{Mode: core.ScopeSelfAttest},
		Device: "emulator-5554",
	}
	d, err := daemon.New(proj, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// TestServeMCPRealHTTPRequiresBearerToken is the actual network wiring this
// package's unit (internal/mcpserver's in-memory-transport tests) can't
// cover: mask serve's MCP endpoint really binds 127.0.0.1, really rejects a
// request without the right bearer token, and really answers a tool call
// for one that has it.
func TestServeMCPRealHTTPRequiresBearerToken(t *testing.T) {
	d := testMCPDaemon(t)
	addr, token, stop, err := startMCPServer(d)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	url := "http://" + addr + "/"

	// No token at all -> the raw HTTP layer must reject it before MCP even
	// gets a chance to.
	resp, err := http.Post(url, "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("want 401 with no token, got %d", resp.StatusCode)
	}

	// Wrong token -> still rejected.
	ctx := context.Background()
	wrongClient := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "v0"}, nil)
	_, err = wrongClient.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: url, HTTPClient: &http.Client{Transport: bearerRoundTripper{token: "wrong"}},
	}, nil)
	if err == nil {
		t.Fatal("want Connect to fail with a wrong bearer token")
	}

	// Right token -> works end to end over real HTTP.
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "v0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: url, HTTPClient: &http.Client{Transport: bearerRoundTripper{token: token}},
	}, nil)
	if err != nil {
		t.Fatalf("Connect with the right token should succeed: %v", err)
	}
	defer session.Close()

	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "mask_devices"})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("mask_devices call reported an error: %+v", res.Content)
	}
}
