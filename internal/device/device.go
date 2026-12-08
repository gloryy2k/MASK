// Package device defines the device-adapter interface Core depends on, so
// Core can be unit-tested against test/fakedevice without a real device
// (CLAUDE.md W1, CONTRACTS §10). Real adb/su/frida-server wiring lands in W2+.
package device

import "context"

// Executor runs a resolved argv (adb/su/frida-server CLI invocation) and
// returns its output. This is the only seam Core's gate/harness use to touch
// a device, so swapping in a fake makes Core fully testable without hardware.
type Executor interface {
	Exec(ctx context.Context, argv []string) (stdout string, stderr string, err error)
}
