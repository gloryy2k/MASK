// Package actions holds the actual logic behind device-touching CLI
// commands (CONTRACTS §9), parameterized instead of reading cobra's global
// flag vars, so both cmd/mask (CLI) and internal/mcpserver (MCP tools, v1.x)
// can call the exact same code - never two implementations of what "mask
// devices"/"mask teardown" means.
package actions

import (
	"context"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
)

// Devices lists adb devices (optionally filtered to one serial) and probes
// each one's Capability. Never gated (capability "device.read", CONTRACTS §5).
func Devices(ctx context.Context, ex device.Executor, filterSerial string) (*core.Envelope, []device.Capability, int) {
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
