// Package fakedevice is a device.Executor test double: it records every argv
// it was asked to run instead of touching a real device (CONTRACTS §10 —
// Core must be testable without hardware).
package fakedevice

import "context"

// Fake records calls and returns the canned Stdout/Stderr/Err on every Exec.
type Fake struct {
	Calls  [][]string
	Stdout string
	Stderr string
	Err    error
}

// Exec records a copy of argv (so later mutation by the caller can't change
// history) and returns the canned result.
func (f *Fake) Exec(_ context.Context, argv []string) (string, string, error) {
	f.Calls = append(f.Calls, append([]string(nil), argv...))
	return f.Stdout, f.Stderr, f.Err
}
