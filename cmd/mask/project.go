package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/core"
)

func newProjectCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "project",
		Short: "Quan ly project (~/.mask/projects/<name>)",
	}
	cmd.AddCommand(newProjectListCmd())
	cmd.AddCommand(newProjectShowCmd())
	cmd.AddCommand(newProjectAllowPackageCmd())
	cmd.AddCommand(newProjectAllowDeviceCmd())
	cmd.AddCommand(newProjectSetScopeModeCmd())
	return cmd
}

func newProjectShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "In toan bo project.yaml (--project) duoi dang data co cau truc",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runProjectShow()
		},
	}
}

func newProjectAllowPackageCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "allow-package <pkg>",
		Short: "Them package vao scope.allow_packages cua project (--project)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runProjectAllow("allow_packages", args[0])
		},
	}
}

func newProjectAllowDeviceCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "allow-device <serial>",
		Short: "Them device vao scope.allow_devices cua project (--project)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runProjectAllow("allow_devices", args[0])
		},
	}
}

func newProjectSetScopeModeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "set-scope-mode <self-attest|enforced>",
		Short: "Doi scope.mode cua project (--project) - 'enforced' la dieu kien gate truoc khi bat agent/MCP",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runProjectSetScopeMode(args[0])
		},
	}
}

// runProjectSetScopeMode flips scope.mode - "enforced" makes Gate.Execute
// actually deny an out-of-scope target instead of only warning (CLAUDE.md
// v1.x gate condition, internal/core/gate.go's scopeDenied).
func runProjectSetScopeMode(mode string) error {
	const command = "project.set-scope-mode"
	m := core.ScopeMode(mode)
	if m != core.ScopeSelfAttest && m != core.ScopeEnforced {
		return emit(command, nil, nil, &core.Error{
			Code: command + ".bad_mode", Msg: "mode phai la 'self-attest' hoac 'enforced', got: " + mode, Where: command,
		}, core.ExitUsage)
	}
	proj, dir, errResult := requireProject(command)
	if errResult != nil {
		return errResult
	}
	proj.Scope.Mode = m
	if err := proj.Save(dir); err != nil {
		return emit(command, nil, nil, &core.Error{Code: command + ".write_failed", Msg: err.Error(), Where: command}, core.ExitGeneral)
	}
	return emit(command, nil, map[string]any{"scope": proj.Scope}, nil, core.ExitOK)
}

func newProjectListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "Liet ke project da tao qua 'mask init'",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runProjectList()
		},
	}
}

type projectSummary struct {
	Name    string `json:"name"`
	Package string `json:"package"`
	Device  string `json:"device,omitempty"`
	Scope   string `json:"scope"`
}

func runProjectList() error {
	root, err := core.ProjectsRoot()
	if err != nil {
		return emit("project.list", nil, nil, &core.Error{Code: "project.list_failed", Msg: err.Error(), Where: "project.list"}, core.ExitGeneral)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			entries = nil
		} else {
			return emit("project.list", nil, nil, &core.Error{Code: "project.list_failed", Msg: err.Error(), Where: "project.list"}, core.ExitGeneral)
		}
	}

	var projects []projectSummary
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		proj, _, err := core.LoadProject(e.Name())
		if err != nil {
			continue // not a valid project dir (e.g. leftover junk) - skip, don't fail the whole list
		}
		projects = append(projects, projectSummary{
			Name: proj.Name, Package: proj.Target.Package, Device: proj.Device, Scope: string(proj.Scope.Mode),
		})
	}

	if flagJSON {
		printJSON(core.NewEnvelope("project.list", nil, map[string]any{"projects": projects}))
	} else {
		if len(projects) == 0 {
			fmt.Println("chua co project nao (chay 'mask init <name> --package <pkg>' truoc)")
		}
		for _, p := range projects {
			fmt.Printf("▶ %s  pkg=%s device=%s scope=%s\n", p.Name, p.Package, p.Device, p.Scope)
		}
	}
	return exit(core.ExitOK)
}

func runProjectShow() error {
	proj, _, errResult := requireProject("project.show")
	if errResult != nil {
		return errResult
	}
	if flagJSON {
		printJSON(core.NewEnvelope("project.show", nil, proj))
	} else {
		fmt.Printf("▶ %s  pkg=%s device=%s profile=%s\n", proj.Name, proj.Target.Package, proj.Device, proj.Profile)
		fmt.Printf("  scope: mode=%s authorized=%v allow_packages=%v allow_devices=%v\n",
			proj.Scope.Mode, proj.Scope.Authorized, proj.Scope.AllowPackages, proj.Scope.AllowDevices)
		if proj.Scope.Expires != "" {
			fmt.Printf("  expires: %s\n", proj.Scope.Expires)
		}
		if proj.Scope.Note != "" {
			fmt.Printf("  note: %s\n", proj.Scope.Note)
		}
	}
	return exit(core.ExitOK)
}

// runProjectAllow appends value to the project's scope.allow_packages or
// scope.allow_devices (field is one of those two exact names) — CONTRACTS
// §3 shows both as multi-entry lists (e.g. testing 2 devices under one
// project), but `mask init` only ever seeds one of each; this is the only
// way to grow the list afterward other than hand-editing project.yaml.
func runProjectAllow(field, value string) error {
	command := "project." + map[string]string{"allow_packages": "allow-package", "allow_devices": "allow-device"}[field]
	proj, dir, errResult := requireProject(command)
	if errResult != nil {
		return errResult
	}
	list := &proj.Scope.AllowPackages
	if field == "allow_devices" {
		list = &proj.Scope.AllowDevices
	}
	for _, v := range *list {
		if v == value {
			return emit(command, nil, map[string]any{"scope": proj.Scope}, nil, core.ExitOK) // already there, no-op success
		}
	}
	*list = append(*list, value)
	if err := proj.Save(dir); err != nil {
		return emit(command, nil, nil, &core.Error{Code: command + ".write_failed", Msg: err.Error(), Where: command}, core.ExitGeneral)
	}
	return emit(command, nil, map[string]any{"scope": proj.Scope}, nil, core.ExitOK)
}
