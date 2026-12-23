// Package mcpserver exposes `mask serve`'s daemon as MCP tools (CONTRACTS
// §9/§6, CLAUDE.md's v1.x agent-driving scope): one tool per CLI command,
// every gated one going through the daemon's own Gate/Approver so a human
// watching it (the daemon's terminal today, the TUI later) controls what an
// agent actually runs - the agent is just another actor hitting the same
// gate (PLAN.md Part 4).
//
// This is a validation slice, not the full 9-command mirror CONTRACTS §9
// lists: mask_devices (never gated) and mask_teardown (gated) exercise the
// synchronous and pending_approval paths end to end; mask_check_approval is
// the poll CONTRACTS §6 documents for a caller with no shared terminal.
package mcpserver

import (
	"context"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/glory/mask/internal/actions"
	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/daemon"
	"github.com/glory/mask/internal/device"
)

// New builds the MCP server for d's project. d is the ONLY Bus/Gate this
// server ever uses - never a fresh one - so every tool call's approval
// request is visible wherever d's Bus is already being watched.
func New(d *daemon.Daemon) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "mask", Version: "0.1"}, nil)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "mask_devices",
		Description: "Liet ke thiet bi adb + probe capability. Read-only, khong qua gate.",
	}, devicesHandler)

	mcp.AddTool(s, &mcp.Tool{
		Name: "mask_teardown",
		Description: "Kill frida-server + hoan nguyen cert/proxy neu duoc yeu cau. Buoc revert cert/proxy " +
			"la device-wide + GATED: tool nay tra ve ngay voi status=pending_approval + approval_id thay vi " +
			"cho nguoi duyet (CONTRACTS SS6) - nguoi dung duyet qua terminal cua 'mask serve' (hoac TUI). " +
			"Dung mask_check_approval de theo doi ket qua.",
	}, teardownHandler(d))

	mcp.AddTool(s, &mcp.Tool{
		Name:        "mask_check_approval",
		Description: "Kiem tra trang thai mot approval_id da nhan duoc tu mot tool khac dang pending_approval.",
	}, checkApprovalHandler(d))

	return s
}

type devicesArgs struct {
	Device string `json:"device,omitempty" jsonschema:"loc ket qua theo serial nay; rong = tat ca thiet bi"`
}

func devicesHandler(ctx context.Context, _ *mcp.CallToolRequest, args devicesArgs) (*mcp.CallToolResult, *core.Envelope, error) {
	env, _, _ := actions.Devices(ctx, device.RealExecutor{}, args.Device)
	return nil, env, nil
}

type teardownArgs struct {
	RevertCert  bool `json:"revert_cert,omitempty" jsonschema:"go system CA da cai o mask setup (gated, device-wide)"`
	RevertProxy bool `json:"revert_proxy,omitempty" jsonschema:"tat global proxy da dat o mask setup (gated, device-wide)"`
}

// teardownResult: Envelope is populated once the action is actually known
// (ran, denied, or errored); when Status is "pending_approval" Envelope is
// omitted entirely and ApprovalID is what mask_check_approval needs.
type teardownResult struct {
	Status     string         `json:"status"` // "ok" | "pending_approval"
	ApprovalID string         `json:"approval_id,omitempty"`
	Envelope   *core.Envelope `json:"envelope,omitempty"`
}

func teardownHandler(d *daemon.Daemon) func(context.Context, *mcp.CallToolRequest, teardownArgs) (*mcp.CallToolResult, teardownResult, error) {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args teardownArgs) (*mcp.CallToolResult, teardownResult, error) {
		proj := d.Project
		if proj.Device == "" {
			return nil, teardownResult{}, fmt.Errorf("project %q has no device set (mask init --device, or project set-scope-mode)", proj.Name)
		}
		dir, err := core.ProjectDir(proj.Name)
		if err != nil {
			return nil, teardownResult{}, err
		}
		// actions.Teardown runs under d.Context(), not this call's own ctx:
		// once SubmitFunc returns pending_approval, this MCP request is
		// over, but the gated action must keep waiting for a human decision
		// that may come long after (Daemon.Context's doc comment).
		env, _, pendingID := d.SubmitFunc(ctx, func() (*core.Envelope, int, error) {
			e, c := actions.Teardown(d.Context(), device.RealExecutor{},
				actions.TeardownOpts{RevertCert: args.RevertCert, RevertProxy: args.RevertProxy},
				core.ActorAgent, proj, dir, proj.Device, d.Bus, d.Gate)
			return e, c, nil
		})
		if pendingID != "" {
			return nil, teardownResult{Status: "pending_approval", ApprovalID: pendingID}, nil
		}
		return nil, teardownResult{Status: "ok", Envelope: env}, nil
	}
}

type checkApprovalArgs struct {
	ApprovalID string `json:"approval_id" jsonschema:"approval_id nhan duoc tu mot tool dang pending_approval"`
}

type checkApprovalResult struct {
	Status string `json:"status"` // "pending" | "allow" | "deny" | "timeout" | "unknown"
}

func checkApprovalHandler(d *daemon.Daemon) func(context.Context, *mcp.CallToolRequest, checkApprovalArgs) (*mcp.CallToolResult, checkApprovalResult, error) {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args checkApprovalArgs) (*mcp.CallToolResult, checkApprovalResult, error) {
		status, found := d.CheckApproval(args.ApprovalID)
		if !found {
			return nil, checkApprovalResult{Status: "unknown"}, nil
		}
		return nil, checkApprovalResult{Status: status}, nil
	}
}
