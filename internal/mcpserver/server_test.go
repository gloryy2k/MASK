package mcpserver

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/daemon"
)

func testServer(t *testing.T) (*mcp.ClientSession, *daemon.Daemon) {
	t.Helper()
	proj := &core.ProjectConfig{
		Name:   "t1",
		Target: core.Target{Package: "com.acme.bank"},
		Scope:  core.Scope{Mode: core.ScopeSelfAttest, AllowPackages: []string{"com.acme.bank"}},
		Device: "emulator-5554",
	}
	d, err := daemon.New(proj, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })

	server := New(d)
	ctx := context.Background()
	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	if _, err := server.Connect(ctx, serverTransport, nil); err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "v0"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session, d
}

// structured decodes a CallToolResult's StructuredContent into dst (it
// crosses the (in-memory) wire as generic JSON, not the server's original Go
// struct).
func structured(t *testing.T, res *mcp.CallToolResult, dst any) {
	t.Helper()
	if res.IsError {
		t.Fatalf("tool call reported an error: %+v", res.Content)
	}
	b, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, dst); err != nil {
		t.Fatalf("decode structured content: %v\nraw: %s", err, b)
	}
}

func TestMCPDevicesToolListsDevices(t *testing.T) {
	session, _ := testServer(t)
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "mask_devices"})
	if err != nil {
		t.Fatal(err)
	}
	var env core.Envelope
	structured(t, res, &env)
	// No real adb in this test environment - devices.adb_failed or
	// devices.none_found are both fine; what matters is the tool round-trips
	// through MCP and returns a well-formed envelope, not that a device
	// exists.
	if env.Command != "devices" {
		t.Fatalf("want command=devices, got %+v", env)
	}
}

// TestMCPTeardownGatedFlowEndToEnd is this slice's main point: an agent
// calling a gated tool gets pending_approval immediately (never blocks the
// tool call on a human decision), mask_check_approval reports "pending"
// until a human resolves it via Daemon.Resolve (standing in for `mask
// serve`'s terminal prompt or the future TUI), and only then does the
// action actually run.
func TestMCPTeardownGatedFlowEndToEnd(t *testing.T) {
	session, d := testServer(t)
	ctx := context.Background()

	// revert_cert with no cert ever installed (LastSetup.CertHash == "")
	// would just skip - force a gated path by pre-seeding a cert hash so
	// Teardown's revert-cert branch actually runs RunGatedSteps.
	d.Project.LastSetup.CertHash = "deadbeef"

	res, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "mask_teardown",
		Arguments: map[string]any{"revert_cert": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	var tr struct {
		Status     string `json:"status"`
		ApprovalID string `json:"approval_id"`
	}
	structured(t, res, &tr)
	if tr.Status != "pending_approval" || tr.ApprovalID == "" {
		t.Fatalf("want pending_approval with an approval_id, got %+v (content=%+v)", tr, res.Content)
	}

	status, found := waitForApproval(t, d, tr.ApprovalID, "pending")
	if !found || status != "pending" {
		t.Fatalf("want daemon-side status=pending, got %q found=%v", status, found)
	}

	checkRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "mask_check_approval",
		Arguments: map[string]any{"approval_id": tr.ApprovalID},
	})
	if err != nil {
		t.Fatal(err)
	}
	var cr struct {
		Status string `json:"status"`
	}
	structured(t, checkRes, &cr)
	if cr.Status != "pending" {
		t.Fatalf("want mask_check_approval status=pending, got %q", cr.Status)
	}

	if !d.Resolve(tr.ApprovalID, core.DecisionAllow) {
		t.Fatal("Resolve should find the pending approval")
	}

	status, found = waitForApproval(t, d, tr.ApprovalID, "allow")
	if !found || status != "allow" {
		t.Fatalf("want daemon-side status=allow after Resolve, got %q found=%v", status, found)
	}

	checkRes2, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "mask_check_approval",
		Arguments: map[string]any{"approval_id": tr.ApprovalID},
	})
	if err != nil {
		t.Fatal(err)
	}
	structured(t, checkRes2, &cr)
	if cr.Status != "allow" {
		t.Fatalf("want mask_check_approval status=allow after Resolve, got %q", cr.Status)
	}
}

func TestMCPCheckApprovalUnknownIDReportsUnknown(t *testing.T) {
	session, _ := testServer(t)
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "mask_check_approval",
		Arguments: map[string]any{"approval_id": "not-a-real-id"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var cr struct {
		Status string `json:"status"`
	}
	structured(t, res, &cr)
	if cr.Status != "unknown" {
		t.Fatalf("want status=unknown, got %q", cr.Status)
	}
}

// TestMCPToolListHasAllCommandsAndCheckApproval locks in New's tool list -
// every CONTRACTS §9 command plus mask_check_approval, nothing forgotten
// (and nothing accidentally duplicated under a different name) now that all
// 9 commands are wired, not just the validation slice's 2.
func TestMCPToolListHasAllCommandsAndCheckApproval(t *testing.T) {
	session, _ := testServer(t)
	res, err := session.ListTools(context.Background(), &mcp.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"mask_init", "mask_doctor", "mask_devices", "mask_scan", "mask_setup",
		"mask_mode", "mask_run", "mask_report", "mask_teardown", "mask_check_approval",
	}
	got := map[string]bool{}
	for _, tl := range res.Tools {
		got[tl.Name] = true
	}
	for _, name := range want {
		if !got[name] {
			t.Errorf("tool %q missing from tools/list", name)
		}
	}
	if len(res.Tools) != len(want) {
		t.Errorf("want %d tools, got %d: %+v", len(want), len(res.Tools), got)
	}
}

func TestMCPDoctorToolReturnsEnvelope(t *testing.T) {
	session, _ := testServer(t)
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "mask_doctor"})
	if err != nil {
		t.Fatal(err)
	}
	var env core.Envelope
	structured(t, res, &env)
	if env.Command != "doctor" {
		t.Fatalf("want command=doctor, got %+v", env)
	}
}

// TestMCPInitToolCreatesProject is mask_init's one difference from every
// other tool: it acts on a brand new project, not d.Project.
func TestMCPInitToolCreatesProject(t *testing.T) {
	session, _ := testServer(t)
	t.Setenv("USERPROFILE", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "mask_init",
		Arguments: map[string]any{"name": "agent-created", "package": "com.other.app", "device": "emulator-5554"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var env core.Envelope
	structured(t, res, &env)
	if !env.OK || env.Command != "init" {
		t.Fatalf("want ok init envelope, got %+v", env)
	}
	if _, _, err := core.LoadProject("agent-created"); err != nil {
		t.Fatalf("mask_init should have persisted the project: %v", err)
	}
}

// TestMCPScanToolDeniedWhenOutOfScopeAndEnforced exercises the fix this
// round made to Scan: it now runs through gate.Execute (capability
// device.read, never gated) purely so Gate.Execute's scope check applies to
// it like every other app-scoped action - before this, scan had no scope
// check at all, even in enforced mode.
func TestMCPScanToolDeniedWhenOutOfScopeAndEnforced(t *testing.T) {
	proj := &core.ProjectConfig{
		Name:   "t2",
		Target: core.Target{Package: "com.acme.bank"},
		Scope:  core.Scope{Mode: core.ScopeEnforced, AllowPackages: []string{"com.acme.bank"}},
		Device: "emulator-5554",
	}
	d, err := daemon.New(proj, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	server := New(d)
	ctx := context.Background()
	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	if _, err := server.Connect(ctx, serverTransport, nil); err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "v0"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	res, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "mask_scan",
		Arguments: map[string]any{"package": "com.not.allowed"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var env core.Envelope
	structured(t, res, &env)
	if env.OK || env.Error == nil || env.Error.Code != "scan.scope_denied" {
		t.Fatalf("want scan.scope_denied in enforced mode for an out-of-scope package, got %+v", env)
	}
}

func waitForApproval(t *testing.T, d *daemon.Daemon, id, want string) (string, bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if status, found := d.CheckApproval(id); found && status == want {
			return status, found
		}
		time.Sleep(5 * time.Millisecond)
	}
	return d.CheckApproval(id)
}
