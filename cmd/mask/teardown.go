package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/binmgr"
	"github.com/glory/mask/internal/certinstall"
	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
)

type teardownOpts struct {
	revertCert, revertProxy bool
	approve                 bool
}

func newTeardownCmd() *cobra.Command {
	var o teardownOpts
	cmd := &cobra.Command{
		Use:   "teardown",
		Short: "Detach + kill frida-server + hoan nguyen cert/proxy neu duoc yeu cau",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runTeardown(device.RealExecutor{}, o)
		},
	}
	cmd.Flags().BoolVar(&o.revertCert, "revert-cert", false, "go system CA da cai o 'mask setup' (gated)")
	cmd.Flags().BoolVar(&o.revertProxy, "revert-proxy", false, "tat global proxy da dat o 'mask setup' (gated)")
	cmd.Flags().BoolVar(&o.approve, "approve", false, "duyet truoc hanh dong device-wide (cert, proxy) cho lan chay nay")
	return cmd
}

func runTeardown(ex device.Executor, o teardownOpts) error {
	proj, dir, errResult := requireProject("teardown")
	if errResult != nil {
		return errResult
	}
	serial, errResult := requireDevice("teardown", proj)
	if errResult != nil {
		return errResult
	}

	audit, err := core.OpenAudit(dir)
	if err != nil {
		return emit("teardown", nil, nil, &core.Error{Code: "teardown.audit_failed", Msg: err.Error(), Where: "teardown"}, core.ExitGeneral)
	}
	defer audit.Close()
	bus := core.NewBus(audit)
	gate := core.NewGate(bus, cliApprover{approve: o.approve}, &proj.Scope)
	env, code := teardownCore(context.Background(), ex, o, core.ActorHuman, proj, dir, serial, bus, gate)
	if flagJSON {
		printJSON(env)
	} else {
		printHuman(env)
		if data, ok := env.Data.(map[string]any); ok {
			fmt.Printf("▶ frida_killed=%v reverted=%v\n", data["frida_killed"], data["reverted"])
		}
	}
	return exit(code)
}

// teardownCore is runTeardown's actual logic, taking its Bus/Gate/Actor as
// parameters instead of building them itself, so `mask serve`'s MCP tool
// (internal/mcpserver) can run the exact same steps against the daemon's
// own long-lived Bus/Gate with Actor: core.ActorAgent, and get the envelope
// back directly instead of it being printed to this process's stdout.
func teardownCore(ctx context.Context, ex device.Executor, o teardownOpts, actor core.Actor, proj *core.ProjectConfig, dir, serial string, bus *core.Bus, gate *core.Gate) (*core.Envelope, int) {
	runID := time.Now().UTC().Format("20060102T150405")
	target := "device:" + serial

	bus.Publish(core.Event{RunID: runID, Project: flagProject, Type: "action.started",
		Fields: map[string]any{"action": "teardown", "target": serial}})

	reverted := []string{}
	fridaKilled := false

	// adb root first (not gated): userdebug AVD images ship no `su` binary at
	// all (W0 finding) — `pkill`/`rm`/`remount` below need the adb shell itself
	// to already be root.
	bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 1, "n": 4, "name": "adb root", "status": "running"}})
	_, _, rootErr := ex.Exec(ctx, []string{"adb", "-s", serial, "root"})
	bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 1, "n": 4, "name": "adb root", "status": statusOf(rootErr == nil)}})

	bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 2, "n": 4, "name": "kill frida-server", "status": "running"}})
	if proj.LastSetup.FridaPort != 0 {
		_, runErr := core.RunHarness(ctx, "teardown", false, func(s core.PlanStep) error {
			_, _, e := ex.Exec(ctx, s.Argv)
			return e
		}, binmgr.TeardownPlan(serial, proj.LastSetup.FridaPort)...)
		fridaKilled = runErr == nil
	}
	bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 2, "n": 4, "name": "kill frida-server", "status": statusOf(fridaKilled)}})

	bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 3, "n": 4, "name": "revert cert", "status": "running"}})
	if o.revertCert {
		if proj.LastSetup.CertHash == "" {
			bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 3, "n": 4, "name": "revert cert", "status": "skipped"}})
		} else {
			err := runGatedSteps(ctx, gate, actor, target, "go system CA",
				certinstall.RevertPlan(serial, proj.LastSetup.CertHash), func(s core.PlanStep) error {
					_, _, e := ex.Exec(ctx, s.Argv)
					return e
				})
			if err != nil {
				code := core.ExitGeneral
				if errors.Is(err, core.ErrDenied) {
					code = core.ExitDenied
				}
				return finishTeardown(bus, runID, reverted, fridaKilled, &core.Error{
					Code: "teardown.cert_denied", Msg: err.Error(), Where: "teardown",
				}, code)
			}
			reverted = append(reverted, "cert")
			proj.LastSetup.CertHash, proj.LastSetup.CertRemotePath = "", ""
			bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 3, "n": 4, "name": "revert cert", "status": "ok"}})
		}
	} else {
		bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 3, "n": 4, "name": "revert cert", "status": "skipped"}})
	}

	bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 4, "n": 4, "name": "revert proxy", "status": "running"}})
	if o.revertProxy && proj.LastSetup.ProxyAddr != "" {
		err := gate.Execute(ctx, core.GatedAction{
			Actor: actor, Capabilities: []string{"device.wide.proxy"}, Target: target, Title: "tat global proxy",
			Argv: []string{"adb", "-s", serial, "shell", "settings", "put", "global", "http_proxy", ":0"},
			Run: func() error {
				_, _, e := ex.Exec(ctx, []string{"adb", "-s", serial, "shell", "settings", "put", "global", "http_proxy", ":0"})
				return e
			},
		})
		if err != nil {
			code := core.ExitGeneral
			if errors.Is(err, core.ErrDenied) {
				code = core.ExitDenied
			}
			return finishTeardown(bus, runID, reverted, fridaKilled, &core.Error{
				Code: "teardown.proxy_denied", Msg: err.Error(), Where: "teardown",
			}, code)
		}
		reverted = append(reverted, "proxy")
		proj.LastSetup.ProxyAddr = ""
		bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 4, "n": 4, "name": "revert proxy", "status": "ok"}})
	} else {
		bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 4, "n": 4, "name": "revert proxy", "status": "skipped"}})
	}

	_ = proj.Save(dir)
	return finishTeardown(bus, runID, reverted, fridaKilled, nil, core.ExitOK)
}

// finishTeardown builds the result envelope - teardownCore's two callers
// (the CLI's runTeardown, and the future MCP tool) decide for themselves
// whether/how to print it.
func finishTeardown(bus *core.Bus, runID string, reverted []string, fridaKilled bool, errPayload *core.Error, code int) (*core.Envelope, int) {
	clean := errPayload == nil
	data := map[string]any{"reverted": reverted, "frida_killed": fridaKilled, "clean": clean}
	bus.Publish(core.Event{RunID: runID, Type: "action.done", Fields: map[string]any{
		"action": "teardown", "status": statusOf(clean),
	}})
	runID2 := runID
	env := core.NewEnvelope("teardown", &runID2, data)
	if errPayload != nil {
		env.Fail(errPayload)
	}
	return env, code
}
