// Package certinstall builds the device-side steps to install a CA as a
// system certificate. v0.1 only implements the "remount" method (emulator
// x86_64, -writable-system — CONTRACTS §9 cert.method=remount). "module" and
// "bind-mount" (real device, Android 14+ APEX Conscrypt) are v0.1 follow-on
// (CLAUDE.md: emulator x86_64 trước, máy thật follow-on) — not implemented here.
package certinstall

import "github.com/glory/mask/internal/core"

// RemotePath is the legacy system cert store path Android reads before APEX
// Conscrypt (works on emulator images with a writable /system).
func RemotePath(hash string) string {
	return "/system/etc/security/cacerts/" + hash + ".0"
}

// RemountPlan builds the three argv steps that install localPemPath as a
// system CA on an emulator: remount /system writable, push the cert under
// its hashed name, then make it world-readable like the other system certs.
// Each step is DEVICE-WIDE (affects every app) — callers must route every
// step through core.Gate with capability "device.wide.cert" (CONTRACTS §5/§6);
// this package only builds argv, it never executes or gates anything itself.
func RemountPlan(serial, localPemPath, hash string) []core.StepFunc {
	remote := RemotePath(hash)
	return []core.StepFunc{
		func() core.PlanStep {
			return core.PlanStep{Desc: "remount /system writable", Capability: "device.wide.cert", Gated: true,
				Argv: []string{"adb", "-s", serial, "remount"}}
		},
		func() core.PlanStep {
			return core.PlanStep{Desc: "push CA as system cert " + remote, Capability: "device.wide.cert", Gated: true,
				Argv: []string{"adb", "-s", serial, "push", localPemPath, remote}}
		},
		func() core.PlanStep {
			return core.PlanStep{Desc: "chmod 644 " + remote, Capability: "device.wide.cert", Gated: true,
				Argv: []string{"adb", "-s", serial, "shell", "chmod", "644", remote}}
		},
	}
}

// RevertPlan removes a previously installed system cert (CONTRACTS §9 teardown
// --revert-cert). Also device-wide — also gated.
func RevertPlan(serial, hash string) []core.StepFunc {
	remote := RemotePath(hash)
	return []core.StepFunc{
		func() core.PlanStep {
			return core.PlanStep{Desc: "remount /system writable", Capability: "device.wide.cert", Gated: true,
				Argv: []string{"adb", "-s", serial, "remount"}}
		},
		func() core.PlanStep {
			return core.PlanStep{Desc: "remove system cert " + remote, Capability: "device.wide.cert", Gated: true,
				Argv: []string{"adb", "-s", serial, "shell", "rm", "-f", remote}}
		},
	}
}
