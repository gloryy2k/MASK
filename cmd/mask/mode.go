package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/actions"
	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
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

func (o modeOpts) toActions() actions.ModeOpts {
	return actions.ModeOpts{
		Mode: o.mode, FridaBin: o.fridaBin, ModulesDir: o.modulesDir,
		FlowLog: o.flowLog, TargetHosts: o.targetHosts, WindowSec: o.windowSec,
	}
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

func runMode(ex device.Executor, moduleName, pkg string, o modeOpts) error {
	proj, dir, errResult := requireProject("mode")
	if errResult != nil {
		return errResult
	}
	serial, errResult := requireDevice("mode", proj)
	if errResult != nil {
		return errResult
	}

	ctx := context.Background()
	mo := o.toActions()

	if flagPlan {
		step, err := actions.PlanStepForModule(moduleName, pkg, proj, mo)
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

	lock, errResult := requireNoLiveDaemon("mode", dir)
	if errResult != nil {
		return errResult
	}
	defer lock.Release()

	audit, err := core.OpenAudit(dir)
	if err != nil {
		return emit("mode", nil, nil, &core.Error{Code: "mode.audit_failed", Msg: err.Error(), Where: "mode"}, core.ExitGeneral)
	}
	defer audit.Close()
	bus := core.NewBus(audit)
	gate := core.NewGate(bus, cliApprover{approve: o.approve}, &proj.Scope)

	env, code := actions.Mode(ctx, ex, bus, gate, core.ActorHuman, proj, dir, serial, moduleName, pkg, mo)
	if flagJSON {
		printJSON(env)
	} else {
		printHuman(env)
		if env.OK {
			if d, ok := env.Data.(map[string]any); ok {
				v, _ := d["verify"].(verify.Output)
				fmt.Printf("▶ module=%v mode_used=%v rung=%v verify=%s(%s)\n", d["module"], d["mode_used"], d["rung"], v.Overall, v.Confidence)
			}
		}
	}
	return exit(code)
}
