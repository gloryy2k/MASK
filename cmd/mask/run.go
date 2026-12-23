package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/actions"
	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
	"github.com/glory/mask/internal/mastg"
	"github.com/glory/mask/internal/modes"
	"github.com/glory/mask/internal/verify"
)

type runOpts struct {
	modeOpts
	profile string
}

func newRunCmd() *cobra.Command {
	var o runOpts
	o.mode = "auto"
	cmd := &cobra.Command{
		Use:   "run <pkg>",
		Short: "Chay mode engine theo profile (v0.1: default-dynamic = ssl-unpin)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runProfile(device.RealExecutor{}, args[0], o)
		},
	}
	cmd.Flags().StringVar(&o.profile, "profile", "default-dynamic", "ten profile (configs/profiles/<ten>.yaml)")
	cmd.Flags().StringVar(&o.mode, "mode", "auto", "auto (leo thang) hoac id mode cu the cho moi module")
	cmd.Flags().StringVar(&o.fridaBin, "frida-bin", "frida", "duong dan frida CLI (venv/frida-tools)")
	cmd.Flags().StringVar(&o.modulesDir, "modules-dir", "modules", "thu muc chua modules/<module>/module.yaml")
	cmd.Flags().StringVar(&o.flowLog, "flow-log", "", "file JSON-lines bang chung flow - ghi boi 'mitmdump -s tools/mitmproxy/flow_addon.py --set flow_log=<path>' (rong = bo qua tls-probe, verify=unknown)")
	cmd.Flags().StringSliceVar(&o.targetHosts, "target-hosts", nil, "host dich de tls-probe quan sat (lay tu 'mask scan')")
	cmd.Flags().IntVar(&o.windowSec, "window-sec", 20, "thoi gian cho nguoi van hanh bam luong app (CONTRACTS Muc 7)")
	cmd.Flags().BoolVar(&o.approve, "approve", false, "duyet truoc hanh dong gated cho lan chay nay")
	return cmd
}

func runProfile(ex device.Executor, pkg string, o runOpts) error {
	proj, dir, errResult := requireProject("run")
	if errResult != nil {
		return errResult
	}
	serial, errResult := requireDevice("run", proj)
	if errResult != nil {
		return errResult
	}

	ctx := context.Background()
	mo := o.modeOpts.toActions()

	if flagPlan {
		profile, err := modes.LoadProfile(fmt.Sprintf("configs/profiles/%s.yaml", o.profile))
		if err != nil {
			return emit("run", nil, nil, &core.Error{Code: "run.profile_not_found", Msg: err.Error(), Where: "run"}, core.ExitUsage)
		}
		var steps []core.StepFunc
		for _, m := range profile.Modules {
			step, err := actions.PlanStepForModule(m, pkg, proj, mo)
			if err != nil {
				return emit("run", nil, nil, &core.Error{Code: "run.plan_failed", Msg: err.Error(), Where: "run"}, core.ExitGeneral)
			}
			steps = append(steps, func() core.PlanStep { return step })
		}
		plan := core.BuildPlan("run", steps...)
		plan.DryRun = true
		if flagJSON {
			printJSON(&core.Envelope{SchemaVersion: core.SchemaVersion, Command: "run", OK: true, Data: plan, Warnings: []core.Warning{}})
		} else {
			printPlanHuman(plan)
		}
		return exit(core.ExitOK)
	}

	lock, errResult := requireNoLiveDaemon("run", dir)
	if errResult != nil {
		return errResult
	}
	defer lock.Release()

	audit, err := core.OpenAudit(dir)
	if err != nil {
		return emit("run", nil, nil, &core.Error{Code: "run.audit_failed", Msg: err.Error(), Where: "run"}, core.ExitGeneral)
	}
	defer audit.Close()
	bus := core.NewBus(audit)
	gate := core.NewGate(bus, cliApprover{approve: o.approve}, &proj.Scope)

	env, code := actions.Run(ctx, ex, bus, gate, core.ActorHuman, proj, dir, serial, pkg, o.profile, mo)
	if flagJSON {
		printJSON(env)
	} else {
		printHuman(env)
		if env.OK {
			printRunHuman(env.Data)
		}
	}
	return exit(code)
}

func printRunHuman(data any) {
	d, ok := data.(map[string]any)
	if !ok {
		return
	}
	fmt.Printf("▶ profile: %v\n", d["profile"])
	modulesOut, _ := d["modules"].([]map[string]any)
	for _, m := range modulesOut {
		v, _ := m["verify"].(verify.Output)
		fmt.Printf("▶ module=%v mode_used=%v rung=%v verify=%s(%s)\n", m["module"], m["mode_used"], m["rung"], v.Overall, v.Confidence)
	}
	flows, _ := d["flows"].(map[string]any)
	fmt.Printf("▶ flows: count=%v decrypted=%v hosts=%v\n", flows["count"], flows["decrypted"], flows["hosts"])
	findings, _ := d["findings"].([]mastg.Finding)
	printFindingsHuman(findings)
}

func printFindingsHuman(findings []mastg.Finding) {
	fmt.Printf("▶ findings: %d\n", len(findings))
	for _, f := range findings {
		fmt.Printf("  - %s %s/%s host=%s\n", f.MastgTest, f.Status, f.Confidence, f.Host)
	}
}
