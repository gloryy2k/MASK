package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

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
	ctx := context.Background()
	ex := device.RealExecutor{}

	serials, err := device.ListSerials(ctx, ex)
	if err != nil {
		return emit("devices", nil, nil, &core.Error{
			Code: "devices.adb_failed", Msg: err.Error(), Where: "devices",
			Hint: "kiem tra adb co trong PATH va adb server dang chay (adb start-server)",
		}, core.ExitDevice)
	}
	if flagDevice != "" {
		filtered := serials[:0]
		for _, s := range serials {
			if s == flagDevice {
				filtered = append(filtered, s)
			}
		}
		serials = filtered
	}
	if len(serials) == 0 {
		return emit("devices", nil, map[string]any{"devices": []device.Capability{}}, &core.Error{
			Code: "devices.none_found", Msg: "khong thay device nao qua adb", Where: "devices",
			Hint: "cam dien thoai/bat emulator roi kiem tra bang 'adb devices'",
		}, core.ExitDevice)
	}

	caps := make([]device.Capability, 0, len(serials))
	for _, s := range serials {
		caps = append(caps, device.Probe(ctx, ex, s))
	}

	if flagJSON {
		printJSON(core.NewEnvelope("devices", nil, map[string]any{"devices": caps}))
	} else {
		printDevicesHuman(caps)
	}
	return exit(core.ExitOK)
}

func printDevicesHuman(caps []device.Capability) {
	for _, c := range caps {
		fmt.Printf("▶ %s  kind=%s abi=%v api=%v root=%v(%s)\n",
			c.Serial, c.Kind, c.ABI.Value, c.AndroidAPI.Value, c.Root.Value, c.Root.Confidence)
	}
}
