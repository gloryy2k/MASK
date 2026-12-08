package main

import (
	"os"

	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/core"
)

func newInitCmd() *cobra.Command {
	var pkg string
	cmd := &cobra.Command{
		Use:   "init <name>",
		Short: "Tao project + scope (self-attest), truoc moi lenh cham thiet bi",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runInit(args[0], pkg, flagDevice)
		},
	}
	cmd.Flags().StringVar(&pkg, "package", "", "package app duoc test (bat buoc)")
	_ = cmd.MarkFlagRequired("package")
	return cmd
}

func runInit(name, pkg, device string) error {
	if device == "" {
		return emit("init", nil, nil, &core.Error{
			Code: "init.missing_device", Msg: "--device bat buoc", Where: "init",
			Hint: "truyen --device <serial>, dung voi mask devices sau khi co o W2",
		}, core.ExitUsage)
	}

	dir, err := core.ProjectDir(name)
	if err != nil {
		return emit("init", nil, nil, &core.Error{Code: "init.home_dir", Msg: err.Error(), Where: "init"}, core.ExitGeneral)
	}
	if _, statErr := os.Stat(dir); statErr == nil {
		return emit("init", nil, nil, &core.Error{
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
		return emit("init", nil, nil, &core.Error{Code: "init.write_failed", Msg: err.Error(), Where: "init"}, core.ExitGeneral)
	}

	// Audit NDJSON is always on (CLAUDE.md) — record the project's first action.
	audit, err := core.OpenAudit(dir)
	if err == nil {
		defer audit.Close()
		bus := core.NewBus(audit)
		bus.Publish(core.Event{
			Actor: core.ActorHuman, Type: "action.done", Project: name,
			Fields: map[string]any{"action": "init", "status": "ok"},
		})
	}

	data := map[string]any{"project": name, "path": dir, "scope": proj.Scope}
	return emit("init", nil, data, nil, core.ExitOK)
}
