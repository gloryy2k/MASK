// Package binmgr manages the frida-server binary: picking the right build
// for a device's ABI, pushing/running it bound to 127.0.0.1 only, and tearing
// it down (CLAUDE.md: "bind 127.0.0.1 + adb-forward, random port, teardown
// khi xong/abort — đừng mở 27042 ra mạng"). Download/extraction of the
// release asset is W2+ follow-on; this file covers the part that doesn't need
// network access to test: naming, and the push/run/teardown argv steps.
package binmgr

import (
	"fmt"

	"github.com/glory/mask/internal/core"
)

// RemotePath is where frida-server is pushed on-device. A fixed, recognizable
// name (not upstream's own) so teardown can find and kill it reliably.
const RemotePath = "/data/local/tmp/mask-frida-server"

// abiAsset maps a device ABI (CONTRACTS §4 DeviceCapability.ABI) to the
// frida-server release asset's ABI suffix.
var abiAsset = map[string]string{
	"arm64-v8a":   "android-arm64",
	"armeabi-v7a": "android-arm",
	"x86_64":      "android-x86_64",
	"x86":         "android-x86",
}

// AssetName is the exact frida-server GitHub release asset filename for a
// (version, abi) pair, e.g. "frida-server-16.4.1-android-x86_64.xz".
func AssetName(version, abi string) (string, error) {
	suffix, ok := abiAsset[abi]
	if !ok {
		return "", fmt.Errorf("binmgr: unsupported abi %q (frida-server has no build for it)", abi)
	}
	return fmt.Sprintf("frida-server-%s-%s.xz", version, suffix), nil
}

// Plan builds the push/chmod/run/forward steps for a frida-server binary
// already extracted at localPath. It binds 127.0.0.1 only and forwards that
// exact port via adb — never exposes the daemon to the network. These are
// plain (non-gated) infra steps: CONTRACTS §9 setup only routes the cert step
// through the gate, not frida-server bring-up.
// No "su -c" wrapper on the run/kill steps below: v0.1 targets emulator
// x86_64 userdebug/eng AVD images, rooted via `adb root` (CONTRACTS/PLAN
// "nhánh đơn giản") — the shell is already root and these images ship no
// `su` binary at all (confirmed on real AVD during the W0 spike). Magisk-style
// `su` is only needed on real rooted devices, a v0.1 follow-on.
func Plan(serial, localPath string, port int) []core.StepFunc {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	return []core.StepFunc{
		func() core.PlanStep {
			return core.PlanStep{Desc: "push frida-server",
				Argv: []string{"adb", "-s", serial, "push", localPath, RemotePath}}
		},
		func() core.PlanStep {
			return core.PlanStep{Desc: "chmod +x frida-server",
				Argv: []string{"adb", "-s", serial, "shell", "chmod", "755", RemotePath}}
		},
		func() core.PlanStep {
			return core.PlanStep{Desc: "run frida-server bound to 127.0.0.1",
				// shortcut: ">/dev/null 2>&1" is required, not cosmetic — without
				// it frida-server inherits the adb shell's stdout pipe and the
				// local `adb shell ... &` call hangs forever even though the
				// remote process backgrounds fine (confirmed on real device, W0).
				Argv: []string{"adb", "-s", serial, "shell", RemotePath, "-l", addr, ">/dev/null", "2>&1", "&"}}
		},
		func() core.PlanStep {
			return core.PlanStep{Desc: "adb forward local port",
				Argv: []string{"adb", "-s", serial, "forward", fmt.Sprintf("tcp:%d", port), fmt.Sprintf("tcp:%d", port)}}
		},
	}
}

// TeardownPlan kills frida-server and removes the adb forward (CLAUDE.md:
// teardown on finish/abort; CONTRACTS §9 `mask teardown`).
func TeardownPlan(serial string, port int) []core.StepFunc {
	return []core.StepFunc{
		func() core.PlanStep {
			return core.PlanStep{Desc: "kill frida-server",
				Argv: []string{"adb", "-s", serial, "shell", "pkill", "-f", RemotePath}}
		},
		func() core.PlanStep {
			return core.PlanStep{Desc: "remove adb forward",
				Argv: []string{"adb", "-s", serial, "forward", "--remove", fmt.Sprintf("tcp:%d", port)}}
		},
	}
}
