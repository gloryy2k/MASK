package actions

import (
	"context"
	"errors"
	"time"

	"github.com/glory/mask/internal/binmgr"
	"github.com/glory/mask/internal/certinstall"
	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
)

// TeardownOpts mirrors `mask teardown`'s flags (CONTRACTS §9).
type TeardownOpts struct {
	RevertCert, RevertProxy bool
}

// Teardown is `mask teardown`'s actual logic: kill frida-server, and
// optionally revert the cert/proxy gated actions `mask setup` made. Takes
// Bus/Gate/Actor as parameters so both the CLI (its own per-run Bus/Gate,
// Actor: core.ActorHuman) and `mask serve`'s MCP tool (the daemon's
// long-lived Bus/Gate, Actor: core.ActorAgent) run the exact same steps and
// get the envelope back as data, never printed here.
func Teardown(ctx context.Context, ex device.Executor, o TeardownOpts, actor core.Actor, proj *core.ProjectConfig, dir, serial string, bus *core.Bus, gate *core.Gate) (*core.Envelope, int) {
	runID := time.Now().UTC().Format("20060102T150405")
	target := "device:" + serial

	bus.Publish(core.Event{RunID: runID, Project: proj.Name, Type: "action.started",
		Fields: map[string]any{"action": "teardown", "target": serial}})

	reverted := []string{}
	fridaKilled := false
	// saveErr: first error persisting the revert to project.yaml - see the
	// matching comment in setup.go. Without it, teardown could report
	// "clean": true for a device revert that project.yaml never recorded.
	var saveErr error
	trackSave := func(err error) {
		if err != nil && saveErr == nil {
			saveErr = err
		}
	}

	// adb root first (not gated): userdebug AVD images ship no `su` binary at
	// all (W0 finding) — `pkill`/`rm`/`remount` below need the adb shell itself
	// to already be root.
	bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 1, "n": 4, "name": "adb root", "status": "running"}})
	_, _, rootErr := ex.Exec(ctx, []string{"adb", "-s", serial, "root"})
	bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 1, "n": 4, "name": "adb root", "status": StatusOf(rootErr == nil)}})

	bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 2, "n": 4, "name": "kill frida-server", "status": "running"}})
	snapshot := proj.LastSetupSnapshot()
	if snapshot.FridaPort != 0 {
		_, runErr := core.RunHarness(ctx, "teardown", false, func(s core.PlanStep) error {
			_, _, e := ex.Exec(ctx, s.Argv)
			return e
		}, binmgr.TeardownPlan(serial, snapshot.FridaPort)...)
		fridaKilled = runErr == nil
	}
	bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 2, "n": 4, "name": "kill frida-server", "status": StatusOf(fridaKilled)}})

	bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 3, "n": 4, "name": "revert cert", "status": "running"}})
	if o.RevertCert {
		if snapshot.CertHash == "" {
			bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 3, "n": 4, "name": "revert cert", "status": "skipped"}})
		} else {
			err := RunGatedSteps(ctx, gate, actor, target, "go system CA",
				certinstall.RevertPlan(serial, snapshot.CertHash), func(s core.PlanStep) error {
					_, _, e := ex.Exec(ctx, s.Argv)
					return e
				})
			if err != nil {
				code := core.ExitGeneral
				if errors.Is(err, core.ErrDenied) {
					code = core.ExitDenied
				}
				return finishTeardown(bus, runID, reverted, fridaKilled, nil, &core.Error{
					Code: "teardown.cert_denied", Msg: err.Error(), Where: "teardown",
				}, code)
			}
			reverted = append(reverted, "cert")
			trackSave(proj.SetLastSetup(dir, func(s *core.SetupState) { s.CertHash, s.CertRemotePath = "", "" }))
			bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 3, "n": 4, "name": "revert cert", "status": "ok"}})
		}
	} else {
		bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 3, "n": 4, "name": "revert cert", "status": "skipped"}})
	}

	bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 4, "n": 4, "name": "revert proxy", "status": "running"}})
	if o.RevertProxy && snapshot.ProxyAddr != "" {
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
			return finishTeardown(bus, runID, reverted, fridaKilled, nil, &core.Error{
				Code: "teardown.proxy_denied", Msg: err.Error(), Where: "teardown",
			}, code)
		}
		reverted = append(reverted, "proxy")
		trackSave(proj.SetLastSetup(dir, func(s *core.SetupState) { s.ProxyAddr = "" }))
		bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 4, "n": 4, "name": "revert proxy", "status": "ok"}})
	} else {
		bus.Publish(core.Event{RunID: runID, Type: "step", Fields: map[string]any{"i": 4, "n": 4, "name": "revert proxy", "status": "skipped"}})
	}

	trackSave(proj.SaveLocked(dir))
	code := core.ExitOK
	if saveErr != nil {
		code = core.ExitPartial
	}
	return finishTeardown(bus, runID, reverted, fridaKilled, saveErr, nil, code)
}

// finishTeardown builds the result envelope - Teardown's callers (the CLI's
// runTeardown, the MCP tool) decide for themselves whether/how to print it.
// clean is false whenever saveErr != nil: a device revert that project.yaml
// never recorded must not be reported as a clean teardown (ponytail-audit
// finding 4) - a later `mask setup`/`teardown` would read the stale state back.
func finishTeardown(bus *core.Bus, runID string, reverted []string, fridaKilled bool, saveErr error, errPayload *core.Error, code int) (*core.Envelope, int) {
	clean := errPayload == nil && saveErr == nil
	data := map[string]any{"reverted": reverted, "frida_killed": fridaKilled, "clean": clean}
	if saveErr != nil {
		data["persist_error"] = saveErr.Error()
	}
	bus.Publish(core.Event{RunID: runID, Type: "action.done", Fields: map[string]any{
		"action": "teardown", "status": StatusOf(clean),
	}})
	runID2 := runID
	env := core.NewEnvelope("teardown", &runID2, data)
	if errPayload != nil {
		env.Fail(errPayload)
	} else if saveErr != nil {
		env.AddWarning("teardown.persist_failed", "da revert tren thiet bi nhung khong luu duoc project.yaml: "+saveErr.Error())
	}
	return env, code
}
