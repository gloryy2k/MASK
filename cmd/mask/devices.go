package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/actions"
	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
)

func newDevicesCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "devices",
		Short: "Liet ke thiet bi adb + probe capability (read-only)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDevices()
		},
	}
}

func runDevices() error {
	env, caps, code := actions.Devices(context.Background(), device.RealExecutor{}, flagDevice)
	if flagJSON {
		printJSON(env)
	} else if code == core.ExitOK {
		printDevicesHuman(caps)
	} else {
		printHuman(env)
	}
	return exit(code)
}

func printDevicesHuman(caps []device.Capability) {
	for _, c := range caps {
		fmt.Printf("▶ %s  kind=%s abi=%v api=%v root=%v(%s)\n",
			c.Serial, c.Kind, c.ABI.Value, c.AndroidAPI.Value, c.Root.Value, c.Root.Confidence)
	}
}
