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
	return cmd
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
