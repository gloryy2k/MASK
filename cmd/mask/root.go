package main

import (
	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/core"
)

// Common flags every command accepts (CONTRACTS §9). --plan only has effect
// on commands that touch a device; W1 ships none yet (init, doctor don't).
var (
	flagJSON    bool
	flagPlan    bool
	flagDevice  string
	flagProject string
)

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "mask",
		Short:         "MASK — Android pentest orchestrator (setup, ssl-unpin, verify, report)",
		Version:       "v0.1 (schema " + core.SchemaVersion + ")",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().BoolVar(&flagJSON, "json", false, "print the response envelope as one JSON object")
	root.PersistentFlags().BoolVar(&flagPlan, "plan", false, "print the exact argv this command would run, then stop (device-touching commands only)")
	root.PersistentFlags().StringVar(&flagDevice, "device", "", "device serial")
	root.PersistentFlags().StringVar(&flagProject, "project", "", "project name (~/.mask/projects/<name>)")

	root.AddCommand(newInitCmd())
	root.AddCommand(newProjectCmd())
	root.AddCommand(newDoctorCmd())
	root.AddCommand(newDevicesCmd())
	root.AddCommand(newSetupCmd())
	root.AddCommand(newTeardownCmd())
	root.AddCommand(newScanCmd())
	root.AddCommand(newModeCmd())
	root.AddCommand(newRunCmd())
	root.AddCommand(newReportCmd())
	root.AddCommand(newTuiCmd())
	root.AddCommand(newServeCmd())
	return root
}
