package main

import "github.com/glory/mask/internal/core"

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
