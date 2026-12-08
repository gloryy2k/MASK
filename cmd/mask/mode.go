package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
	"github.com/glory/mask/internal/safety"
	"github.com/glory/mask/internal/verify"
)

type modeOpts struct {
	mode        string
	fridaBin    string
	modulesDir  string
	flowLog     string
	targetHosts []string
	windowSec   int
	approve     bool
}

func newModeCmd() *cobra.Command {
	var o modeOpts
	cmd := &cobra.Command{
		Use:   "mode <module> <pkg>",
		Short: "Chay 1 module (vd ssl-unpin) qua mode engine - leo rung hoac ep 1 mode",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runMode(device.RealExecutor{}, args[0], args[1], o)
		},
	}
	cmd.Flags().StringVar(&o.mode, "mode", "auto", "auto (leo thang) hoac id mode cu the (ep rung, bo qua ladder)")
	cmd.Flags().StringVar(&o.fridaBin, "frida-bin", "frida", "duong dan frida CLI (venv/frida-tools)")
	cmd.Flags().StringVar(&o.modulesDir, "modules-dir", "modules", "thu muc chua modules/<module>/module.yaml")
	cmd.Flags().StringVar(&o.flowLog, "flow-log", "", "file JSON-lines bang chung flow - ghi boi 'mitmdump -s tools/mitmproxy/flow_addon.py --set flow_log=<path>' (rong = bo qua tls-probe, verify=unknown)")
	cmd.Flags().StringSliceVar(&o.targetHosts, "target-hosts", nil, "host dich de tls-probe quan sat (lay tu 'mask scan')")
	cmd.Flags().IntVar(&o.windowSec, "window-sec", 20, "thoi gian cho nguoi van hanh bam luong app (CONTRACTS Muc 7)")
	cmd.Flags().BoolVar(&o.approve, "approve", false, "duyet truoc hanh dong gated (vd device.module_cfg) cho lan chay nay")
	return cmd
}

// gatedCapNames mirrors CONTRACTS §5's gated set, duplicated here only for
// the human --plan display (core.Gate has its own authoritative copy that
// actually enforces default-deny; this one is cosmetic).
var gatedCapNames = map[string]bool{
	"frida.inject_custom": true,
	"device.module_cfg":   true,
	"device.wide.cert":    true,
	"device.wide.proxy":   true,
	"apk.modify":          true,
	"fs.delete":           true,
	"net.egress":          true,
}

func anyGated(caps []string) bool {
	for _, c := range caps {
		if gatedCapNames[c] {
			return true
		}
	}
	return false
}

func resolvePID(ctx context.Context, ex device.Executor, serial, pkg string) (int, error) {
	out, _, err := ex.Exec(ctx, []string{"adb", "-s", serial, "shell", "pidof", pkg})
	if err != nil {
		return 0, err
	}
	out = strings.TrimSpace(out)
	if out == "" {
		return 0, fmt.Errorf("pidof %s: khong thay process (app dang chay chua?)", pkg)
	}
	return strconv.Atoi(strings.Fields(out)[0])
}

// observeFromFlowLog reads --flow-log once and folds it into per-host
// signals for every --target-hosts entry (CONTRACTS §7 input). A missing
// --flow-log is not an error — v0.1's tls-probe is "driven_by: human" and
// not auto-wired to a live proxy yet, so verify just stays "unknown". Every
// raw event is also republished as a fenced `flow` event (CONTRACTS §2) so
// the TUI's Traffic tab and `run.data.flows` see it, not just tls-probe.
func observeFromFlowLog(bus *core.Bus, runID, project, path string, hosts []string, window time.Duration) ([]verify.HostObservation, error) {
	if path == "" {
		return nil, fmt.Errorf("mode: --flow-log rong, bo qua tls-probe")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	events, err := verify.ReadFlowLog(f)
	if err != nil {
		return nil, err
	}
	for _, e := range events {
		bus.Publish(safety.NewFlowEvent(runID, project, safety.FlowMeta{
			Host: e.Host, Method: e.Method, Path: e.Path, Status: e.Status,
			ReqBytes: e.ReqBytes, RespBytes: e.RespBytes, TLS: e.TLS,
			Decrypted: e.Decrypted, EvidenceRef: e.EvidenceRef,
		}))
	}
	src := verify.FlowLogSource{Events: events}
	obs := make([]verify.HostObservation, 0, len(hosts))
	for _, h := range hosts {
		sig, err := src.Observe(context.Background(), h, window)
		if err != nil {
			return nil, err
		}
		obs = append(obs, verify.HostObservation{Host: h, Signals: sig})
	}
	return obs, nil
}

func runMode(ex device.Executor, moduleName, pkg string, o modeOpts) error {
	if flagProject == "" {
		return emit("mode", nil, nil, &core.Error{Code: "mode.missing_project", Msg: "--project bat buoc", Where: "mode"}, core.ExitUsage)
	}
	proj, dir, err := core.LoadProject(flagProject)
	if err != nil {
		return emit("mode", nil, nil, &core.Error{Code: "mode.project_not_found", Msg: err.Error(), Where: "mode"}, core.ExitUsage)
	}
	serial := flagDevice
	if serial == "" {
		serial = proj.Device
	}
	if serial == "" {
		return emit("mode", nil, nil, &core.Error{Code: "mode.missing_device", Msg: "--device bat buoc", Where: "mode"}, core.ExitUsage)
	}
	if proj.LastSetup.FridaPort == 0 {
		return emit("mode", nil, nil, &core.Error{
			Code: "mode.no_frida_port", Msg: "chua co frida-server dang chay", Where: "mode",
			Hint: "chay 'mask setup --frida-server-bin ...' truoc",
		}, core.ExitDevice)
	}

	ctx := context.Background()

	if flagPlan {
		step, err := planStepForModule(moduleName, pkg, proj, o)
		if err != nil {
			return emit("mode", nil, nil, &core.Error{Code: "mode.plan_failed", Msg: err.Error(), Where: "mode"}, core.ExitGeneral)
		}
		plan := core.BuildPlan("mode", func() core.PlanStep { return step })
		plan.DryRun = true
		if flagJSON {
			printJSON(&core.Envelope{SchemaVersion: core.SchemaVersion, Command: "mode", OK: true, Data: plan, Warnings: []core.Warning{}})
		} else {
			printPlanHuman(plan)
		}
		return exit(core.ExitOK)
	}

	audit, err := core.OpenAudit(dir)
	if err != nil {
		return emit("mode", nil, nil, &core.Error{Code: "mode.audit_failed", Msg: err.Error(), Where: "mode"}, core.ExitGeneral)
	}
	defer audit.Close()
	bus := core.NewBus(audit)
	gate := core.NewGate(bus, cliApprover{approve: o.approve}, &proj.Scope)
	runID := time.Now().UTC().Format("20060102T150405")

	bus.Publish(core.Event{RunID: runID, Project: flagProject, Actor: core.ActorHuman, Type: "action.started",
		Fields: map[string]any{"action": "mode", "target": pkg, "module": moduleName}})

	mod, result, errPayload, code := runModule(ctx, ex, moduleName, pkg, serial, dir, proj, o, bus, gate, runID)
	if errPayload != nil {
		bus.Publish(core.Event{RunID: runID, Type: "action.done", Fields: map[string]any{"action": "mode", "status": "error"}})
		return emit("mode", &runID, nil, errPayload, code)
	}

	data := map[string]any{"module": mod.Module, "mode_used": result.ModeUsed, "rung": result.Rung, "verify": result.Verify}
	status := "ok"
	if result.Verify.Overall == "unknown" {
		status, code = "partial", core.ExitPartial
	}
	bus.Publish(core.Event{RunID: runID, Type: "action.done", Fields: map[string]any{"action": "mode", "status": status}})

	env := core.NewEnvelope("mode", &runID, data)
	if code == core.ExitPartial {
		env.AddWarning("mode.verify_unknown", "het rung, tls-probe van unknown - khong tuyen bo da unpin")
	}
	if flagJSON {
		printJSON(env)
	} else {
		printHuman(env)
	}
	return exit(code)
}
