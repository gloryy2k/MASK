package actions

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
	"github.com/glory/mask/internal/mastg"
	"github.com/glory/mask/internal/modes"
	"github.com/glory/mask/internal/verify"
)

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

// Run executes profileName's modules in sequence against pkg (CONTRACTS §9
// run) — the non-plan, non-printing half of `mask run`'s logic, reused
// as-is by the MCP tool.
func Run(ctx context.Context, ex device.Executor, bus *core.Bus, gate *core.Gate, actor core.Actor, proj *core.ProjectConfig, dir, serial, pkg, profileName string, o ModeOpts) (*core.Envelope, int) {
	if proj.LastSetupSnapshot().FridaPort == 0 {
		return failEnvelope("run", &core.Error{
			Code: "run.no_frida_port", Msg: "chua co frida-server dang chay", Where: "run",
			Hint: "chay 'mask setup --frida-server-bin ...' truoc",
		}, core.ExitDevice)
	}

	profile, err := modes.LoadProfile(fmt.Sprintf("configs/profiles/%s.yaml", profileName))
	if err != nil {
		return failEnvelope("run", &core.Error{Code: "run.profile_not_found", Msg: err.Error(), Where: "run"}, core.ExitUsage)
	}

	runID := time.Now().UTC().Format("20060102T150405")
	bus.Publish(core.Event{RunID: runID, Project: proj.Name, Actor: actor, Type: "action.started",
		Fields: map[string]any{"action": "run", "target": pkg, "profile": profile.Profile}})

	var modulesOut []map[string]any
	var findings []mastg.Finding
	worstCode := core.ExitOK
	for _, m := range profile.Modules {
		mod, result, errPayload, code := RunModule(ctx, ex, m, pkg, serial, dir, proj, o, actor, bus, gate, runID)
		if errPayload != nil {
			bus.Publish(core.Event{RunID: runID, Type: "action.done", Fields: map[string]any{"action": "run", "status": "error"}})
			env := core.NewEnvelope("run", &runID, nil)
			env.Fail(errPayload)
			return env, code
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
		"flows":    flowSummary(o.FlowLog),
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
	return env, worstCode
}
