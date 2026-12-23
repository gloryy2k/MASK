package main

import (
	"path/filepath"

	"github.com/glory/mask/internal/core"
)

// requireProject resolves --project the same way for every command that
// needs one, so the six near-identical copies of this (mode/run/scan/setup/
// teardown/report) report errors with one consistent message instead of
// each having quietly drifted its own wording. Returns a ready-to-return
// error result when --project is missing or doesn't load — callers do:
//
//	proj, dir, errResult := requireProject("scan")
//	if errResult != nil { return errResult }
func requireProject(command string) (*core.ProjectConfig, string, error) {
	if flagProject == "" {
		return nil, "", emit(command, nil, nil, &core.Error{
			Code: command + ".missing_project", Msg: "--project bat buoc (chay 'mask init' truoc)", Where: command,
		}, core.ExitUsage)
	}
	proj, dir, err := core.LoadProject(flagProject)
	if err != nil {
		return nil, "", emit(command, nil, nil, &core.Error{
			Code: command + ".project_not_found", Msg: err.Error(), Where: command,
		}, core.ExitUsage)
	}
	return proj, dir, nil
}

// requireDevice resolves --device, falling back to the project's own
// (CONTRACTS §9: device-scoped commands only - report has no device at all,
// so it doesn't call this).
func requireDevice(command string, proj *core.ProjectConfig) (string, error) {
	serial := flagDevice
	if serial == "" {
		serial = proj.Device
	}
	if serial == "" {
		return "", emit(command, nil, nil, &core.Error{
			Code: command + ".missing_device", Msg: "--device bat buoc (hoac dat trong project.yaml)", Where: command,
		}, core.ExitUsage)
	}
	return serial, nil
}

// requireNoLiveDaemon refuses a one-shot gated command (setup/run/mode/
// teardown) while `mask serve` already holds this project's serve.lock: that
// daemon's Gate has no way to know about a second Gate the one-shot command
// would build, so running both at once risks double-running a destructive,
// device-wide capability (CONTRACTS Muc 6). Held for the whole command via
// the returned Lock (caller does `defer lock.Release()`), not just
// checked-then-released, so a daemon can't start mid-command either.
func requireNoLiveDaemon(command, dir string) (*core.Lock, error) {
	lock, err := core.AcquireLock(filepath.Join(dir, "serve.lock"))
	if err != nil {
		return nil, emit(command, nil, nil, &core.Error{
			Code:  command + ".daemon_running",
			Msg:   "'mask serve' dang chay cho project nay - dung lenh nay de tranh chay trung hanh dong device-wide voi Gate cua daemon; duyet qua TUI/MCP cua daemon thay vao do.",
			Where: command,
		}, core.ExitGeneral)
	}
	return lock, nil
}
