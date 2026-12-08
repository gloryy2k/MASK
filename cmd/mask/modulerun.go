package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
	"github.com/glory/mask/internal/modes"
	"github.com/glory/mask/internal/verify"
)

// planStepForModule builds the --plan preview step for moduleName's first
// (or forced, via --mode) mode — shared by `mask mode` and `mask run` so
// both show the exact argv they'd execute (CONTRACTS §10 invariant 1).
//
// Deliberately does NOT probe the device or consult "nhớ theo app" memory:
// --plan must touch nothing at all (same convention as `mask setup`'s
// --plan, which skips device.Probe too) — a live capability-filtered/
// memory-reordered ladder is only computed for a real run.
func planStepForModule(moduleName, pkg string, proj *core.ProjectConfig, o modeOpts) (core.PlanStep, error) {
	mod, err := modes.LoadModule(filepath.Join(o.modulesDir, moduleName))
	if err != nil {
		return core.PlanStep{}, err
	}
	ladder := mod.Modes // already sorted by rung (LoadModule)
	if o.mode != "" && o.mode != "auto" {
		ladder = filterModeID(ladder, o.mode)
	}
	if len(ladder) == 0 {
		return core.PlanStep{}, errNoFeasibleMode
	}
	target := modes.Target{Host: "127.0.0.1", Port: proj.LastSetup.FridaPort}
	argv, err := modes.BuildArgv(o.fridaBin, target, mod, ladder[0], pkg, 0)
	if err != nil {
		return core.PlanStep{}, err
	}
	return core.PlanStep{
		Desc: "chay mode " + ladder[0].ID + " (module " + mod.Module + ")", Argv: argv,
		Capability: strings.Join(ladder[0].Capabilities, ","), Gated: anyGated(ladder[0].Capabilities),
	}, nil
}

func filterModeID(ladder []modes.Mode, id string) []modes.Mode {
	for _, m := range ladder {
		if m.ID == id {
			return []modes.Mode{m}
		}
	}
	return nil
}

var errNoFeasibleMode = errors.New("khong co mode nao kha thi tren thiet bi nay")

// runModule loads moduleName, selects its ladder (remembered mode first,
// or a single forced --mode), runs it to completion via modes.RunLadder, and
// — on a non-"unknown" verify result — persists the mode that worked
// (PLAN.md W5: "nhớ theo app"). bus/gate/runID are shared across every
// module a caller runs in one command invocation (so `mask run`'s several
// modules share one audit run_id).
func runModule(ctx context.Context, ex device.Executor, moduleName, pkg, serial, dir string, proj *core.ProjectConfig, o modeOpts, bus *core.Bus, gate *core.Gate, runID string) (*modes.Module, modes.RunOutput, *core.Error, int) {
	mod, err := modes.LoadModule(filepath.Join(o.modulesDir, moduleName))
	if err != nil {
		return nil, modes.RunOutput{}, &core.Error{Code: "mode.module_not_found", Msg: err.Error(), Where: "mode"}, core.ExitUsage
	}
	if err := mod.VerifyScripts(); err != nil {
		return nil, modes.RunOutput{}, &core.Error{
			Code: "mode.script_hash_mismatch", Msg: err.Error(), Where: "mode",
			Hint: "file script da bi sua hoac vendor sai - khong chay script chua ghim hash dung",
		}, core.ExitGeneral
	}

	cap := device.Probe(ctx, ex, serial)
	ladder := modes.SelectLadder(mod, cap)

	memPath := filepath.Join(dir, "modes_memory.json")
	mem, err := modes.LoadMemory(memPath)
	if err != nil {
		return mod, modes.RunOutput{}, &core.Error{Code: "mode.memory_failed", Msg: err.Error(), Where: "mode"}, core.ExitGeneral
	}
	key := modes.Key(pkg, proj.Target.VersionName, cap.Fingerprint)
	remembered, _ := mem.Get(key)
	ladder = modes.Reorder(ladder, remembered)

	if o.mode != "" && o.mode != "auto" {
		ladder = filterModeID(ladder, o.mode)
	}
	if len(ladder) == 0 {
		return mod, modes.RunOutput{}, &core.Error{
			Code: "mode.no_feasible_mode", Msg: "khong co mode nao kha thi tren thiet bi nay", Where: "mode",
		}, core.ExitUnsupport
	}

	target := modes.Target{Host: "127.0.0.1", Port: proj.LastSetup.FridaPort}
	gtarget := "app:" + pkg

	in := modes.RunInput{
		Module: mod, Ladder: ladder, FridaBin: o.fridaBin, Target: target, Pkg: pkg,
		ResolvePID: func(ctx context.Context) (int, error) { return resolvePID(ctx, ex, serial, pkg) },
		RunFrida: func(ctx context.Context, m modes.Mode, argv []string) error {
			runCtx, cancel := context.WithTimeout(ctx, time.Duration(o.windowSec)*time.Second+5*time.Second)
			defer cancel()
			return gate.Execute(runCtx, core.GatedAction{
				Actor: core.ActorHuman, Capabilities: m.Capabilities, Target: gtarget,
				Argv: argv, Title: "chay mode " + m.ID,
				Run: func() error { _, _, e := ex.Exec(runCtx, argv); return e },
			})
		},
		Observe: func(ctx context.Context, m modes.Mode) ([]verify.HostObservation, error) {
			return observeFromFlowLog(bus, runID, flagProject, o.flowLog, o.targetHosts, time.Duration(o.windowSec)*time.Second)
		},
		OnTry: func(m modes.Mode) {
			bus.Publish(core.Event{RunID: runID, Type: "mode.try", Fields: map[string]any{"module": mod.Module, "mode": m.ID, "rung": m.Rung}})
		},
		OnResult: func(m modes.Mode, out verify.Output, runErr error) {
			ok := runErr == nil && out.Overall != "unknown"
			fields := map[string]any{"module": mod.Module, "mode": m.ID, "ok": ok, "verify_overall": out.Overall}
			if runErr != nil {
				fields["error"] = runErr.Error()
			}
			bus.Publish(core.Event{RunID: runID, Type: "mode.result", Fields: fields})
		},
	}

	result, runErr := modes.RunLadder(ctx, in)
	if runErr != nil {
		code := core.ExitGeneral
		if runErr == core.ErrDenied {
			code = core.ExitDenied
		}
		return mod, modes.RunOutput{}, &core.Error{Code: "mode.run_failed", Msg: runErr.Error(), Where: "mode"}, code
	}
	if result.Verify.Overall != "unknown" {
		_ = mem.Set(key, result.ModeUsed)
	}
	return mod, result, nil, core.ExitOK
}
