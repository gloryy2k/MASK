// Package mcpserver exposes `mask serve`'s daemon as MCP tools (CONTRACTS
// §9/§6, CLAUDE.md's v1.x agent-driving scope): one tool per CLI command,
// every gated one going through the daemon's own Gate/Approver so a human
// watching it (the daemon's terminal today, the TUI later) controls what an
// agent actually runs - the agent is just another actor hitting the same
// gate (PLAN.md Part 4).
//
// Mirrors CONTRACTS §9's full command list: mask_init, mask_doctor,
// mask_devices, mask_scan, mask_setup, mask_mode, mask_run, mask_report,
// mask_teardown, plus mask_check_approval (the poll tool CONTRACTS §6
// documents for a caller with no shared terminal). mask_init is the one
// exception to "every tool acts on d's project" - it creates a brand new
// project, same as the CLI always did, independent of whichever project
// this particular `mask serve` happens to be running.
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
		Name:        "mask_init",
		Description: "Tao project moi (self-attest scope) - doc lap voi project ma 'mask serve' nay dang chay.",
	}, initHandler)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "mask_doctor",
		Description: "Kiem dependency tren may host (adb/frida/jadx/mitmproxy/...). Khong cham thiet bi, khong qua gate.",
	}, doctorHandler)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "mask_devices",
		Description: "Liet ke thiet bi adb + probe capability. Read-only, khong qua gate.",
	}, devicesHandler)

	mcp.AddTool(s, &mcp.Tool{
		Name: "mask_scan",
		Description: "Pull APK (base+splits) va triage tinh: manifest/endpoint/framework/RASP/integrity. Read-only " +
			"(device.read, khong gated) nhung van qua gate de duoc kiem scope nhu moi hanh dong app-scoped khac.",
	}, scanHandler(d))

	mcp.AddTool(s, &mcp.Tool{
		Name: "mask_setup",
		Description: "Probe + frida-server + cai system CA (GATED, device-wide) + dat proxy (GATED, device-wide). " +
			"Neu co buoc gated dang cho duyet, tra ve ngay status=pending_approval + approval_id (CONTRACTS SS6) - " +
			"dung mask_check_approval de theo doi.",
	}, setupHandler(d))

	mcp.AddTool(s, &mcp.Tool{
		Name: "mask_mode",
		Description: "Chay 1 module (vd ssl-unpin) qua mode engine - leo rung hoac ep 1 mode. Co the GATED tuy " +
			"capability cua mode duoc chon (vd frida.inject_custom) - tra ve pending_approval + approval_id khi do.",
	}, modeHandler(d))

	mcp.AddTool(s, &mcp.Tool{
		Name: "mask_run",
		Description: "Chay toan bo profile (nhieu module tuan tu, vd default-dynamic = ssl-unpin). Co the GATED " +
			"tuy capability tung module - tra ve pending_approval + approval_id khi do.",
	}, runHandler(d))

	mcp.AddTool(s, &mcp.Tool{
		Name:        "mask_report",
		Description: "Render findings.json da luu thanh report (md|json|html). Khong qua gate.",
	}, reportHandler(d))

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

// requireDeviceProject is the daemon-side equivalent of cmd/mask's
// requireDevice - every tool whose action touches a device needs d's
// project to already have one set (mask init --device).
func requireDeviceProject(d *daemon.Daemon) (*core.ProjectConfig, string, error) {
	proj := d.Project
	if proj.Device == "" {
		return nil, "", fmt.Errorf("project %q chua co device (mask init --device, hoac mask project set-scope-mode)", proj.Name)
	}
	dir, err := core.ProjectDir(proj.Name)
	if err != nil {
		return nil, "", err
	}
	return proj, dir, nil
}

type initArgs struct {
	Name    string `json:"name" jsonschema:"ten project moi (thu muc duoi ~/.mask/projects/<name>)"`
	Package string `json:"package" jsonschema:"package app se test"`
	Device  string `json:"device" jsonschema:"serial thiet bi (adb -s <device>)"`
}

func initHandler(ctx context.Context, _ *mcp.CallToolRequest, args initArgs) (*mcp.CallToolResult, *core.Envelope, error) {
	env, _ := actions.Init(args.Name, args.Package, args.Device, core.ActorAgent)
	return nil, env, nil
}

type doctorArgs struct{}

func doctorHandler(ctx context.Context, _ *mcp.CallToolRequest, _ doctorArgs) (*mcp.CallToolResult, *core.Envelope, error) {
	env, _ := actions.Doctor()
	return nil, env, nil
}

type devicesArgs struct {
	Device string `json:"device,omitempty" jsonschema:"loc ket qua theo serial nay; rong = tat ca thiet bi"`
}

func devicesHandler(ctx context.Context, _ *mcp.CallToolRequest, args devicesArgs) (*mcp.CallToolResult, *core.Envelope, error) {
	env, _, _ := actions.Devices(ctx, device.RealExecutor{}, args.Device)
	return nil, env, nil
}

type scanArgs struct {
	Package string `json:"package" jsonschema:"package app se scan (adb pm path)"`
}

func scanHandler(d *daemon.Daemon) func(context.Context, *mcp.CallToolRequest, scanArgs) (*mcp.CallToolResult, *core.Envelope, error) {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args scanArgs) (*mcp.CallToolResult, *core.Envelope, error) {
		proj, dir, err := requireDeviceProject(d)
		if err != nil {
			return nil, nil, err
		}
		env, _ := actions.Scan(ctx, device.RealExecutor{}, d.Gate, core.ActorAgent, dir, proj.Device, args.Package)
		return nil, env, nil
	}
}

// pendingOrDone is the common {status, approval_id, envelope} shape every
// gated tool's result uses - a named field (not an embedded *core.Envelope)
// so the generated output schema doesn't hoist Envelope's own required
// fields up to the top level, which breaks when Envelope is nil for
// pending_approval (found wiring mask_teardown; see its git history).
type pendingOrDone struct {
	Status     string         `json:"status"` // "ok" | "pending_approval"
	ApprovalID string         `json:"approval_id,omitempty"`
	Envelope   *core.Envelope `json:"envelope,omitempty"`
}

func asPendingOrDone(env *core.Envelope, pendingID string) pendingOrDone {
	if pendingID != "" {
		return pendingOrDone{Status: "pending_approval", ApprovalID: pendingID}
	}
	return pendingOrDone{Status: "ok", Envelope: env}
}

type setupArgs struct {
	CACertPath   string `json:"ca_cert_path" jsonschema:"duong dan PEM (Burp/mitmproxy CA) tren may host chay mask serve, de cai lam system cert"`
	ProxyAddr    string `json:"proxy_addr,omitempty" jsonschema:"host:port proxy (vd 10.0.2.2:8080 cho emulator); rong = bo qua buoc proxy"`
	FridaVersion string `json:"frida_version,omitempty" jsonschema:"version frida-server; rong = khong tu tai (chi dung neu co frida_server_bin)"`
	FridaBinPath string `json:"frida_server_bin,omitempty" jsonschema:"duong dan frida-server da giai nen tren host; rong = tu tai tu GitHub release"`
	FridaPort    int    `json:"frida_port,omitempty" jsonschema:"port frida-server tren 127.0.0.1; 0 = tu chon"`
}

func setupHandler(d *daemon.Daemon) func(context.Context, *mcp.CallToolRequest, setupArgs) (*mcp.CallToolResult, pendingOrDone, error) {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args setupArgs) (*mcp.CallToolResult, pendingOrDone, error) {
		proj, dir, err := requireDeviceProject(d)
		if err != nil {
			return nil, pendingOrDone{}, err
		}
		port := actions.ResolveFridaPort(args.FridaPort)
		o := actions.SetupOpts{
			CACertPath: args.CACertPath, ProxyAddr: args.ProxyAddr, FridaVersion: args.FridaVersion,
			FridaBinPath: args.FridaBinPath, FridaPort: port,
		}
		// actions.Setup runs under d.Context(), not this call's own ctx - see
		// teardownHandler's comment, same reasoning for every gated tool below.
		env, _, pendingID := d.SubmitFunc(ctx, func() (*core.Envelope, int, error) {
			e, c := actions.Setup(d.Context(), device.RealExecutor{}, d.Bus, d.Gate, core.ActorAgent, proj, dir, proj.Device, o)
			return e, c, nil
		})
		return nil, asPendingOrDone(env, pendingID), nil
	}
}

// modeOptsFromArgs applies the same defaults cobra's flags do for `mask
// mode`/`mask run` (auto/frida/modules/20s) - MCP args have no cobra
// default, so an agent omitting them (via `omitempty`) must still get the
// CLI's own defaults, not Go's zero values.
func modeOptsFromArgs(mode, fridaBin, modulesDir, flowLog string, targetHosts []string, windowSec int) actions.ModeOpts {
	if mode == "" {
		mode = "auto"
	}
	if fridaBin == "" {
		fridaBin = "frida"
	}
	if modulesDir == "" {
		modulesDir = "modules"
	}
	if windowSec == 0 {
		windowSec = 20
	}
	return actions.ModeOpts{Mode: mode, FridaBin: fridaBin, ModulesDir: modulesDir, FlowLog: flowLog, TargetHosts: targetHosts, WindowSec: windowSec}
}

type modeArgs struct {
	Module      string   `json:"module" jsonschema:"ten module (modules/<module>/module.yaml)"`
	Package     string   `json:"package" jsonschema:"package app dich"`
	Mode        string   `json:"mode,omitempty" jsonschema:"auto (leo rung) hoac id mode cu the; rong = auto"`
	FridaBin    string   `json:"frida_bin,omitempty" jsonschema:"duong dan frida CLI tren may host; rong = 'frida'"`
	ModulesDir  string   `json:"modules_dir,omitempty" jsonschema:"thu muc modules/; rong = 'modules'"`
	FlowLog     string   `json:"flow_log,omitempty" jsonschema:"file JSON-lines bang chung flow tu mitmproxy; rong = bo qua tls-probe (verify unknown)"`
	TargetHosts []string `json:"target_hosts,omitempty" jsonschema:"host dich de tls-probe quan sat (lay tu mask_scan)"`
	WindowSec   int      `json:"window_sec,omitempty" jsonschema:"thoi gian (giay) cho nguoi van hanh bam luong app; 0 = mac dinh 20"`
}

func modeHandler(d *daemon.Daemon) func(context.Context, *mcp.CallToolRequest, modeArgs) (*mcp.CallToolResult, pendingOrDone, error) {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args modeArgs) (*mcp.CallToolResult, pendingOrDone, error) {
		proj, dir, err := requireDeviceProject(d)
		if err != nil {
			return nil, pendingOrDone{}, err
		}
		mo := modeOptsFromArgs(args.Mode, args.FridaBin, args.ModulesDir, args.FlowLog, args.TargetHosts, args.WindowSec)
		env, _, pendingID := d.SubmitFunc(ctx, func() (*core.Envelope, int, error) {
			e, c := actions.Mode(d.Context(), device.RealExecutor{}, d.Bus, d.Gate, core.ActorAgent, proj, dir, proj.Device, args.Module, args.Package, mo)
			return e, c, nil
		})
		return nil, asPendingOrDone(env, pendingID), nil
	}
}

type runArgs struct {
	Package     string   `json:"package" jsonschema:"package app dich"`
	Profile     string   `json:"profile,omitempty" jsonschema:"ten profile (configs/profiles/<ten>.yaml); rong = default-dynamic"`
	Mode        string   `json:"mode,omitempty" jsonschema:"auto (leo rung) hoac id mode cu the cho moi module; rong = auto"`
	FridaBin    string   `json:"frida_bin,omitempty" jsonschema:"duong dan frida CLI tren may host; rong = 'frida'"`
	ModulesDir  string   `json:"modules_dir,omitempty" jsonschema:"thu muc modules/; rong = 'modules'"`
	FlowLog     string   `json:"flow_log,omitempty" jsonschema:"file JSON-lines bang chung flow tu mitmproxy; rong = bo qua tls-probe (verify unknown)"`
	TargetHosts []string `json:"target_hosts,omitempty" jsonschema:"host dich de tls-probe quan sat (lay tu mask_scan)"`
	WindowSec   int      `json:"window_sec,omitempty" jsonschema:"thoi gian (giay) cho nguoi van hanh bam luong app; 0 = mac dinh 20"`
}

func runHandler(d *daemon.Daemon) func(context.Context, *mcp.CallToolRequest, runArgs) (*mcp.CallToolResult, pendingOrDone, error) {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args runArgs) (*mcp.CallToolResult, pendingOrDone, error) {
		proj, dir, err := requireDeviceProject(d)
		if err != nil {
			return nil, pendingOrDone{}, err
		}
		profile := args.Profile
		if profile == "" {
			profile = "default-dynamic"
		}
		mo := modeOptsFromArgs(args.Mode, args.FridaBin, args.ModulesDir, args.FlowLog, args.TargetHosts, args.WindowSec)
		env, _, pendingID := d.SubmitFunc(ctx, func() (*core.Envelope, int, error) {
			e, c := actions.Run(d.Context(), device.RealExecutor{}, d.Bus, d.Gate, core.ActorAgent, proj, dir, proj.Device, args.Package, profile, mo)
			return e, c, nil
		})
		return nil, asPendingOrDone(env, pendingID), nil
	}
}

type reportArgs struct {
	Package string `json:"package" jsonschema:"package app (doi chieu voi target.package cua project, chi canh bao neu lech)"`
	Format  string `json:"format,omitempty" jsonschema:"md|json|html; rong = md"`
}

func reportHandler(d *daemon.Daemon) func(context.Context, *mcp.CallToolRequest, reportArgs) (*mcp.CallToolResult, *core.Envelope, error) {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args reportArgs) (*mcp.CallToolResult, *core.Envelope, error) {
		proj := d.Project
		dir, err := core.ProjectDir(proj.Name)
		if err != nil {
			return nil, nil, err
		}
		format := args.Format
		if format == "" {
			format = "md"
		}
		env, _ := actions.Report(proj, dir, args.Package, format)
		return nil, env, nil
	}
}

type teardownArgs struct {
	RevertCert  bool `json:"revert_cert,omitempty" jsonschema:"go system CA da cai o mask setup (gated, device-wide)"`
	RevertProxy bool `json:"revert_proxy,omitempty" jsonschema:"tat global proxy da dat o mask setup (gated, device-wide)"`
}

func teardownHandler(d *daemon.Daemon) func(context.Context, *mcp.CallToolRequest, teardownArgs) (*mcp.CallToolResult, pendingOrDone, error) {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args teardownArgs) (*mcp.CallToolResult, pendingOrDone, error) {
		proj, dir, err := requireDeviceProject(d)
		if err != nil {
			return nil, pendingOrDone{}, err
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
		return nil, asPendingOrDone(env, pendingID), nil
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
