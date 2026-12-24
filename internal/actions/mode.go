package actions

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
	"github.com/glory/mask/internal/modes"
	"github.com/glory/mask/internal/safety"
	"github.com/glory/mask/internal/verify"
)

// ModeOpts mirrors `mask mode`/`mask run`'s shared mode-engine flags
// (CONTRACTS §9) — everything needed to select and execute a module's
// ladder except who approves (that's the caller's Gate/Approver, not a
// property of what to run).
type ModeOpts struct {
	Mode        string
	FridaBin    string
	ModulesDir  string
	FlowLog     string
	TargetHosts []string
	WindowSec   int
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

var errNoFeasibleMode = errors.New("khong co mode nao kha thi tren thiet bi nay")

// PlanStepForModule builds the --plan preview step for moduleName's first
// (or forced, via o.Mode) mode — shared by `mask mode` and `mask run` so
// both show the exact argv they'd execute (CONTRACTS §10 invariant 1).
//
// Deliberately does NOT probe the device or consult "nhớ theo app" memory:
// --plan must touch nothing at all (same convention as `mask setup`'s
// --plan, which skips device.Probe too) — a live capability-filtered/
// memory-reordered ladder is only computed for a real run.
func PlanStepForModule(moduleName, pkg string, proj *core.ProjectConfig, o ModeOpts) (core.PlanStep, error) {
	mod, err := modes.LoadModule(filepath.Join(o.ModulesDir, moduleName))
	if err != nil {
		return core.PlanStep{}, err
	}
	ladder := mod.Modes // already sorted by rung (LoadModule)
	if o.Mode != "" && o.Mode != "auto" {
		ladder = filterModeID(ladder, o.Mode)
	}
	if len(ladder) == 0 {
		return core.PlanStep{}, errNoFeasibleMode
	}
	target := modes.Target{Host: "127.0.0.1", Port: proj.LastSetupSnapshot().FridaPort}
	argv, err := modes.BuildArgv(o.FridaBin, target, mod, ladder[0], pkg, 0)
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

// RunModule loads moduleName, selects its ladder (remembered mode first,
// or a single forced o.Mode), runs it to completion via modes.RunLadder, and
// — on a non-"unknown" verify result — persists the mode that worked
// (PLAN.md W5: "nhớ theo app"). bus/gate/runID are shared across every
// module a caller runs in one command invocation (so `mask run`'s several
// modules share one audit run_id).
func RunModule(ctx context.Context, ex device.Executor, moduleName, pkg, serial, dir string, proj *core.ProjectConfig, o ModeOpts, actor core.Actor, bus *core.Bus, gate *core.Gate, runID string) (*modes.Module, modes.RunOutput, *core.Error, int) {
	mod, err := modes.LoadModule(filepath.Join(o.ModulesDir, moduleName))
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

	if o.Mode != "" && o.Mode != "auto" {
		ladder = filterModeID(ladder, o.Mode)
	}
	if len(ladder) == 0 {
		return mod, modes.RunOutput{}, &core.Error{
			Code: "mode.no_feasible_mode", Msg: "khong co mode nao kha thi tren thiet bi nay", Where: "mode",
		}, core.ExitUnsupport
	}

	target := modes.Target{Host: "127.0.0.1", Port: proj.LastSetupSnapshot().FridaPort}
	gtarget := "app:" + pkg

	in := modes.RunInput{
		Module: mod, Ladder: ladder, FridaBin: o.FridaBin, Target: target, Pkg: pkg,
		ResolvePID: func(ctx context.Context) (int, error) { return resolvePID(ctx, ex, serial, pkg) },
		RunFrida: func(ctx context.Context, m modes.Mode, argv []string) error {
			runCtx, cancel := context.WithTimeout(ctx, time.Duration(o.WindowSec)*time.Second+5*time.Second)
			defer cancel()
			return gate.Execute(runCtx, core.GatedAction{
				Actor: actor, Capabilities: m.Capabilities, Target: gtarget,
				Argv: argv, Title: "chay mode " + m.ID,
				Run: func() error { _, _, e := ex.Exec(runCtx, argv); return e },
			})
		},
		Observe: func(ctx context.Context, m modes.Mode) ([]verify.HostObservation, error) {
			return observeFromFlowLog(bus, runID, proj.Name, o.FlowLog, o.TargetHosts, time.Duration(o.WindowSec)*time.Second)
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

// Mode runs one module end to end (CONTRACTS §9 mode) — the non-plan,
// non-printing half of `mask mode`'s logic, reused as-is by the MCP tool.
func Mode(ctx context.Context, ex device.Executor, bus *core.Bus, gate *core.Gate, actor core.Actor, proj *core.ProjectConfig, dir, serial, moduleName, pkg string, o ModeOpts) (*core.Envelope, int) {
	if proj.LastSetupSnapshot().FridaPort == 0 {
		return failEnvelope("mode", &core.Error{
			Code: "mode.no_frida_port", Msg: "chua co frida-server dang chay", Where: "mode",
			Hint: "chay 'mask setup --frida-server-bin ...' truoc",
		}, core.ExitDevice)
	}

	runID := time.Now().UTC().Format("20060102T150405")
	bus.Publish(core.Event{RunID: runID, Project: proj.Name, Actor: actor, Type: "action.started",
		Fields: map[string]any{"action": "mode", "target": pkg, "module": moduleName}})

	mod, result, errPayload, code := RunModule(ctx, ex, moduleName, pkg, serial, dir, proj, o, actor, bus, gate, runID)
	if errPayload != nil {
		bus.Publish(core.Event{RunID: runID, Type: "action.done", Fields: map[string]any{"action": "mode", "status": "error"}})
		env := core.NewEnvelope("mode", &runID, nil)
		env.Fail(errPayload)
		return env, code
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
	return env, code
}
