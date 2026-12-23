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
	env, caps, code := devicesCore(context.Background(), device.RealExecutor{}, flagDevice)
	if flagJSON {
		printJSON(env)
	} else if code == core.ExitOK {
		printDevicesHuman(caps)
	} else {
		printHuman(env)
	}
	return exit(code)
}

// devicesCore is runDevices' actual logic, taking its Executor/filter as
// parameters instead of reading device.RealExecutor{}/flagDevice directly,
// so the MCP mask_devices tool (internal/mcpserver) can call it too and get
// the envelope (and typed caps) back as data instead of it being printed to
// stdout.
func devicesCore(ctx context.Context, ex device.Executor, filterSerial string) (*core.Envelope, []device.Capability, int) {
	serials, err := device.ListSerials(ctx, ex)
	if err != nil {
		env := core.NewEnvelope("devices", nil, nil)
		env.Fail(&core.Error{
			Code: "devices.adb_failed", Msg: err.Error(), Where: "devices",
			Hint: "kiem tra adb co trong PATH va adb server dang chay (adb start-server)",
		})
		return env, nil, core.ExitDevice
	}
	if filterSerial != "" {
		filtered := serials[:0]
		for _, s := range serials {
			if s == filterSerial {
				filtered = append(filtered, s)
			}
		}
		serials = filtered
	}
	if len(serials) == 0 {
		env := core.NewEnvelope("devices", nil, map[string]any{"devices": []device.Capability{}})
		env.Fail(&core.Error{
			Code: "devices.none_found", Msg: "khong thay device nao qua adb", Where: "devices",
			Hint: "cam dien thoai/bat emulator roi kiem tra bang 'adb devices'",
		})
		return env, nil, core.ExitDevice
	}

	caps := make([]device.Capability, 0, len(serials))
	for _, s := range serials {
		caps = append(caps, device.Probe(ctx, ex, s))
	}
	return core.NewEnvelope("devices", nil, map[string]any{"devices": caps}), caps, core.ExitOK
}

func printDevicesHuman(caps []device.Capability) {
	for _, c := range caps {
		fmt.Printf("▶ %s  kind=%s abi=%v api=%v root=%v(%s)\n",
			c.Serial, c.Kind, c.ABI.Value, c.AndroidAPI.Value, c.Root.Value, c.Root.Confidence)
	}
}
