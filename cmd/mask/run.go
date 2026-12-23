package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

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

// flowSummary folds --flow-log into the `flows` field CONTRACTS §9 `mask
// run` shows (count/decrypted/hosts) — purely a readout of what was already
// captured, not a new signal source.
func flowSummary(path string) map[string]any {
	empty := map[string]any{"count": 0, "decrypted": 0, "hosts": []string{}}
	if path == "" {
		return empty
	}
	f, err := os.Open(path)
	if err != nil {
		return empty
	}
	defer f.Close()
	events, err := verify.ReadFlowLog(f)
	if err != nil {
		return empty
	}
	decrypted := 0
	hostSet := map[string]bool{}
	for _, e := range events {
		if e.Decrypted {
			decrypted++
		}
		hostSet[e.Host] = true
	}
	hosts := make([]string, 0, len(hostSet))
	for h := range hostSet {
		hosts = append(hosts, h)
	}
	return map[string]any{"count": len(events), "decrypted": decrypted, "hosts": hosts}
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
	if proj.LastSetup.FridaPort == 0 {
		return emit("run", nil, nil, &core.Error{
			Code: "run.no_frida_port", Msg: "chua co frida-server dang chay", Where: "run",
			Hint: "chay 'mask setup --frida-server-bin ...' truoc",
		}, core.ExitDevice)
	}

	profile, err := modes.LoadProfile(fmt.Sprintf("configs/profiles/%s.yaml", o.profile))
	if err != nil {
		return emit("run", nil, nil, &core.Error{Code: "run.profile_not_found", Msg: err.Error(), Where: "run"}, core.ExitUsage)
	}

	ctx := context.Background()

	if flagPlan {
		var steps []core.StepFunc
		for _, m := range profile.Modules {
			step, err := planStepForModule(m, pkg, proj, o.modeOpts)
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

	audit, err := core.OpenAudit(dir)
	if err != nil {
		return emit("run", nil, nil, &core.Error{Code: "run.audit_failed", Msg: err.Error(), Where: "run"}, core.ExitGeneral)
	}
	defer audit.Close()
	bus := core.NewBus(audit)
	gate := core.NewGate(bus, cliApprover{approve: o.approve}, &proj.Scope)
	runID := time.Now().UTC().Format("20060102T150405")

	bus.Publish(core.Event{RunID: runID, Project: flagProject, Actor: core.ActorHuman, Type: "action.started",
		Fields: map[string]any{"action": "run", "target": pkg, "profile": profile.Profile}})

	var modulesOut []map[string]any
	var findings []mastg.Finding
	worstCode := core.ExitOK
	for _, m := range profile.Modules {
		mod, result, errPayload, code := runModule(ctx, ex, m, pkg, serial, dir, proj, o.modeOpts, bus, gate, runID)
		if errPayload != nil {
			bus.Publish(core.Event{RunID: runID, Type: "action.done", Fields: map[string]any{"action": "run", "status": "error"}})
			return emit("run", &runID, nil, errPayload, code)
		}
		modulesOut = append(modulesOut, map[string]any{"module": mod.Module, "mode_used": result.ModeUsed, "rung": result.Rung, "verify": result.Verify})
		if result.Verify.Overall == "unknown" {
			code = core.ExitPartial
		}
		if code > worstCode {
			worstCode = code
		}
		if f, ok := findingFor(mod, result); ok {
			findings = append(findings, f)
		}
	}
	if len(findings) > 0 {
		_ = core.AppendFindings(dir, findings)
	}

	data := map[string]any{
		"profile":  profile.Profile,
		"modules":  modulesOut,
		"flows":    flowSummary(o.flowLog),
		"findings": findings,
	}
	status := "ok"
	if worstCode != core.ExitOK {
		status = "partial"
	}
	bus.Publish(core.Event{RunID: runID, Type: "action.done", Fields: map[string]any{"action": "run", "status": status}})

	env := core.NewEnvelope("run", &runID, data)
	if worstCode == core.ExitPartial {
		env.AddWarning("run.verify_unknown", "it nhat 1 module het rung van unknown - khong tuyen bo da unpin")
	}
	if flagJSON {
		printJSON(env)
	} else {
		printHuman(env)
		fmt.Printf("▶ profile: %s\n", profile.Profile)
		for _, m := range modulesOut {
			v, _ := m["verify"].(verify.Output)
			fmt.Printf("▶ module=%v mode_used=%v rung=%v verify=%s(%s)\n", m["module"], m["mode_used"], m["rung"], v.Overall, v.Confidence)
		}
		flows, _ := data["flows"].(map[string]any)
		fmt.Printf("▶ flows: count=%v decrypted=%v hosts=%v\n", flows["count"], flows["decrypted"], flows["hosts"])
		printFindingsHuman(findings)
	}
	return exit(worstCode)
}

func printFindingsHuman(findings []mastg.Finding) {
	fmt.Printf("▶ findings: %d\n", len(findings))
	for _, f := range findings {
		fmt.Printf("  - %s %s/%s host=%s\n", f.MastgTest, f.Status, f.Confidence, f.Host)
	}
}

// findingFor turns a module's dynamic verify result into a MASTG finding
// (CONTRACTS §8) — only for ssl-unpin, whose module.yaml names its MASTG
// test; other modules (e.g. a future root-hide as its own module) wouldn't
// have a MASTG-TEST id tied to "was pinning bypassed" the same way.
func findingFor(mod *modes.Module, result modes.RunOutput) (mastg.Finding, bool) {
	if mod.Module != "ssl-unpin" || len(mod.MASTG) == 0 {
		return mastg.Finding{}, false
	}
	status, confidence := "pass", "low"
	switch result.Verify.Overall {
	case "verified":
		status, confidence = "fail", "high"
	case "likely":
		status, confidence = "fail", "medium"
	default:
		return mastg.Finding{}, false // unknown: no finding, no claim either way
	}
	id := "f-run-" + mod.Module + "-" + result.ModeUsed
	f, ok := mastg.NewFinding(mod.MASTG[0], id, status, confidence, "agent")
	if !ok {
		return mastg.Finding{}, false
	}
	f.Recommendation = "Pin dung thuat toan manh hon / gan voi attestation phia server; khong chi dua vao client-side cert pinning."
	return f, true
}
