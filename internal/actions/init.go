package actions

import (
	"os"

	"github.com/glory/mask/internal/core"
)

// Init creates a new project (self-attest scope, CONTRACTS §9 init) —
// independent of any daemon/running project, same as the CLI always ran it.
func Init(name, pkg, device string, actor core.Actor) (*core.Envelope, int) {
	if device == "" {
		return failEnvelope("init", &core.Error{
			Code: "init.missing_device", Msg: "--device bat buoc", Where: "init",
			Hint: "truyen --device <serial>, dung voi mask devices sau khi co o W2",
		}, core.ExitUsage)
	}

	dir, err := core.ProjectDir(name)
	if err != nil {
		return failEnvelope("init", &core.Error{Code: "init.home_dir", Msg: err.Error(), Where: "init"}, core.ExitGeneral)
	}
	if _, statErr := os.Stat(dir); statErr == nil {
		return failEnvelope("init", &core.Error{
			Code: "init.exists", Msg: "project da ton tai: " + dir, Where: "init",
		}, core.ExitUsage)
	}

	proj := &core.ProjectConfig{
		SchemaVersion: core.ProjectSchemaVersion,
		Name:          name,
		Target:        core.Target{Package: pkg},
		Scope: core.Scope{
			Mode:          core.ScopeSelfAttest,
			Authorized:    true,
			AllowPackages: []string{pkg},
			AllowDevices:  []string{device},
		},
		Device: device,
	}
	if err := proj.Save(dir); err != nil {
		return failEnvelope("init", &core.Error{Code: "init.write_failed", Msg: err.Error(), Where: "init"}, core.ExitGeneral)
	}

	// Audit NDJSON is always on (CLAUDE.md) — record the project's first action.
	audit, err := core.OpenAudit(dir)
	if err == nil {
		defer audit.Close()
		bus := core.NewBus(audit)
		bus.Publish(core.Event{
			Actor: actor, Type: "action.done", Project: name,
			Fields: map[string]any{"action": "init", "status": "ok"},
		})
	}

	data := map[string]any{"project": name, "path": dir, "scope": proj.Scope}
	return core.NewEnvelope("init", nil, data), core.ExitOK
}
