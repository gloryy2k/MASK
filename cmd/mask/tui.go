package main

import (
	"fmt"
	"os"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
	"github.com/glory/mask/internal/tui"
)

func newTuiCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "tui",
		Short: "Dashboard: scope strip + devices + log/findings (chi doc, khong gated action)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runTui()
		},
	}
}

func runTui() error {
	if !isatty.IsTerminal(os.Stdout.Fd()) {
		fmt.Fprintln(os.Stderr, "mask tui can mot TTY thuc; dung 'mask devices'/'mask report --json' khi chay trong pipe/CI")
		return exit(core.ExitUsage)
	}

	var proj *core.ProjectConfig
	var dir string
	var projErr error
	if flagProject != "" {
		proj, dir, projErr = core.LoadProject(flagProject)
	}

	// binPath is how the Actions tab launches real `mask <cmd>` subprocesses
	// (tea.ExecProcess) - re-invoking the running binary itself, not a
	// separate "mask" assumed to be on PATH.
	binPath, err := os.Executable()
	if err != nil {
		binPath = os.Args[0]
	}

	m := tui.New(device.RealExecutor{}, flagProject, proj, dir, projErr, binPath)
	p := tea.NewProgram(m, tea.WithAltScreen(), tea.WithMouseCellMotion())
	if _, err := p.Run(); err != nil {
		return emit("tui", nil, nil, &core.Error{Code: "tui.run_failed", Msg: err.Error(), Where: "tui"}, core.ExitGeneral)
	}
	return nil
}
