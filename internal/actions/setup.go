package actions

import (
	"context"
	"errors"
	"time"

	"github.com/glory/mask/internal/binmgr"
	"github.com/glory/mask/internal/certinstall"
	"github.com/glory/mask/internal/certutil"
	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
	"github.com/glory/mask/internal/safety"
)

// SetupOpts mirrors `mask setup`'s flags (CONTRACTS §9).
type SetupOpts struct {
	CACertPath   string
	ProxyAddr    string
	FridaVersion string
	FridaBinPath string // local already-extracted frida-server binary; "" = auto-download via binmgr.Download
	FridaPort    int    // already resolved (non-zero) - see ResolveFridaPort
}

// ResolveFridaPort: a fixed non-zero port the caller picked, else a
// time-derived one. Random/non-reproducible by design (CLAUDE.md: random
// port) — --plan previews "what would run now", not a promise across runs.
// Callers resolve this once per invocation and reuse the result for both a
// --plan preview and the real run, so they show/execute the same argv.
func ResolveFridaPort(requested int) int {
	if requested != 0 {
		return requested
	}
	return 41000 + int(time.Now().Unix()%5000)
}

func proxyPlanStep(serial, desc, value string) core.StepFunc {
	return func() core.PlanStep {
		return core.PlanStep{Desc: desc, Capability: "device.wide.proxy", Gated: true,
			Argv: []string{"adb", "-s", serial, "shell", "settings", "put", "global", "http_proxy", value}}
	}
}

// Setup probes the device, pushes+runs frida-server, installs o.CACertPath
// as a system CA (gated, device-wide), and optionally sets a global proxy
// (gated, device-wide) — CONTRACTS §9 setup. The non-plan, non-printing
// half of `mask setup`'s logic, reused as-is by the MCP tool.
func Setup(ctx context.Context, ex device.Executor, bus *core.Bus, gate *core.Gate, actor core.Actor, proj *core.ProjectConfig, dir, serial string, o SetupOpts) (*core.Envelope, int) {
	runID := time.Now().UTC().Format("20060102T150405")
	target := "device:" + serial
	started := time.Now()

	bus.Publish(core.Event{RunID: runID, Project: proj.Name, Actor: actor, Type: "action.started",
		Fields: map[string]any{"action": "setup", "target": serial}})

	data := map[string]any{}
	// saveErr: first error from persisting LastSetup to project.yaml. A device
	// mutation can succeed while the write fails (disk full, permissions) -
	// track it so the envelope doesn't report plain "ok" for a run whose
	// result a future `mask setup`/`teardown` can no longer see on disk.
	var saveErr error
	trackSave := func(err error) {
		if err != nil && saveErr == nil {
			saveErr = err
		}
	}
	n, total := 0, 5
	step := func(name, status string) {
		n++
		bus.Publish(core.Event{RunID: runID, Project: proj.Name, Actor: actor, Type: "step",
			Fields: map[string]any{"i": n, "n": total, "name": name, "status": status}})
	}

	step("probe device", "running")
	cap := device.Probe(ctx, ex, serial)
	data["probe"] = cap
	step("probe device", "ok")

	if cap.Kind != "emulator" {
		return finishSetup(bus, runID, target, data, started, nil, &core.Error{
			Code: "setup.real_device_unsupported", Where: "setup",
			Msg:  "cai cert tren may thuc (module/bind-mount) chua ho tro o v0.1",
			Hint: safety.Hint("setup.real_device_unsupported"),
		}, core.ExitUnsupport)
	}

	// Step 2: adb root (not gated — restarts adbd locally, no device-state
	// change; required before remount/push below on userdebug AVD images,
	// which ship no `su` binary at all, per the W0 spike finding).
	step("adb root", "running")
	_, _, rootErr := ex.Exec(ctx, []string{"adb", "-s", serial, "root"})
	step("adb root", StatusOf(rootErr == nil))

	// Step 3: frida-server (not gated — CONTRACTS §9 setup only gates cert/proxy).
	step("frida-server", "running")
	fridaInfo := map[string]any{"version": o.FridaVersion, "abi": cap.ABI.Value, "running": false}
	fridaOK := false
	fridaBinPath := o.FridaBinPath
	// o.FridaVersion == "" means "don't even try auto-download" (as well as
	// not knowing what to download) — the CLI's --frida-version flag always
	// has a default via cobra, so a real CLI run never hits this; it's what
	// keeps SetupOpts{} built directly in tests from making a real network call.
	if fridaBinPath == "" && o.FridaVersion != "" {
		if abi, ok := cap.ABI.Value.(string); ok && abi != "" {
			if cacheDir, cerr := binmgr.CacheDir(); cerr == nil {
				if p, derr := binmgr.Download(ctx, cacheDir, o.FridaVersion, abi); derr == nil {
					fridaBinPath = p
					fridaInfo["downloaded"] = true
				} else {
					fridaInfo["download_error"] = derr.Error()
				}
			}
		}
	}
	if fridaBinPath == "" {
		fridaInfo["note"] = "bo qua: khong co frida-server (--frida-server-bin rong va tu-tai that bai, xem download_error)"
	} else {
		_, runErr := core.RunHarness(ctx, "setup", false, func(s core.PlanStep) error {
			_, _, e := ex.Exec(ctx, s.Argv)
			return e
		}, binmgr.Plan(serial, fridaBinPath, o.FridaPort)...)
		if runErr != nil {
			fridaInfo["note"] = "push/run frida-server loi: " + runErr.Error()
		} else {
			fridaInfo["port"] = o.FridaPort
			fridaInfo["running"] = true
			fridaOK = true
			trackSave(proj.SetLastSetup(dir, func(s *core.SetupState) { s.FridaPort = o.FridaPort }))
		}
	}
	data["frida"] = fridaInfo
	step("frida-server", StatusOf(fridaOK))

	// Step 4: cert install (GATED, device-wide — one approval per step, no batch).
	step("install system CA", "running")
	certInfo := map[string]any{"installed": false, "method": "remount", "verified": false}
	hash, hashErr := certutil.SubjectHashOld(ctx, o.CACertPath)
	if hashErr != nil {
		certInfo["error"] = hashErr.Error()
		data["cert"] = certInfo
		step("install system CA", "error")
		trackSave(proj.SaveLocked(dir))
		return finishSetup(bus, runID, target, data, started, saveErr, &core.Error{
			Code: "setup.cert_hash_failed", Msg: hashErr.Error(), Where: "setup",
			Hint: "kiem tra --ca-cert la file PEM hop le va openssl co trong PATH",
		}, core.ExitGeneral)
	}
	remote := certinstall.RemotePath(hash)
	certErr := RunGatedSteps(ctx, gate, actor, target, "cai system CA ("+remote+")",
		certinstall.RemountPlan(serial, o.CACertPath, hash), func(s core.PlanStep) error {
			_, _, e := ex.Exec(ctx, s.Argv)
			return e
		})
	if certErr != nil {
		certInfo["error"] = certErr.Error()
		data["cert"] = certInfo
		step("install system CA", "denied")
		trackSave(proj.SaveLocked(dir))
		code := core.ExitGeneral
		if errors.Is(certErr, core.ErrDenied) {
			code = core.ExitDenied
		}
		return finishSetup(bus, runID, target, data, started, saveErr, &core.Error{
			Code: "setup.cert_denied", Msg: certErr.Error(), Where: "setup",
			Hint: "chay lai voi --approve neu ban chinh la nguoi duyet hanh dong device-wide nay",
		}, code)
	}
	certInfo["installed"] = true
	certInfo["hash"] = hash
	certInfo["remote_path"] = remote
	certInfo["verified_via"] = ""
	certInfo["note"] = "verify qua kenh pinning-free (chrome/curl-test-app) chua chay o v0.1 - can thiet bi thuc"
	data["cert"] = certInfo
	step("install system CA", "ok")
	trackSave(proj.SetLastSetup(dir, func(s *core.SetupState) {
		s.CertHash = hash
		s.CertRemotePath = remote
	}))

	// Step 5: proxy (GATED, device-wide).
	step("proxy", "running")
	proxyInfo := map[string]any{"addr": o.ProxyAddr, "on": false}
	if o.ProxyAddr == "" {
		proxyInfo["note"] = "bo qua: khong truyen --proxy-addr"
		data["proxy"] = proxyInfo
		step("proxy", "skipped")
	} else {
		proxyErr := RunGatedSteps(ctx, gate, actor, target, "proxy",
			[]core.StepFunc{proxyPlanStep(serial, "dat global proxy -> "+o.ProxyAddr, o.ProxyAddr)},
			func(s core.PlanStep) error {
				_, _, e := ex.Exec(ctx, s.Argv)
				return e
			})
		if proxyErr != nil {
			proxyInfo["error"] = proxyErr.Error()
			data["proxy"] = proxyInfo
			step("proxy", "denied")
			trackSave(proj.SaveLocked(dir))
			code := core.ExitGeneral
			if errors.Is(proxyErr, core.ErrDenied) {
				code = core.ExitDenied
			}
			return finishSetup(bus, runID, target, data, started, saveErr, &core.Error{
				Code: "setup.proxy_denied", Msg: proxyErr.Error(), Where: "setup",
			}, code)
		}
		proxyInfo["on"] = true
		data["proxy"] = proxyInfo
		step("proxy", "ok")
		trackSave(proj.SetLastSetup(dir, func(s *core.SetupState) { s.ProxyAddr = o.ProxyAddr }))
	}

	trackSave(proj.SaveLocked(dir))

	partial := !fridaOK || certInfo["verified"] != true || saveErr != nil
	if partial {
		return finishSetup(bus, runID, target, data, started, saveErr, nil, core.ExitPartial)
	}
	return finishSetup(bus, runID, target, data, started, saveErr, nil, core.ExitOK)
}

func finishSetup(bus *core.Bus, runID, target string, data map[string]any, started time.Time, saveErr error, errPayload *core.Error, code int) (*core.Envelope, int) {
	if saveErr != nil {
		data["persist_error"] = saveErr.Error()
	}
	data["elapsed_ms"] = time.Since(started).Milliseconds()
	status := "ok"
	if errPayload != nil {
		status = "error"
	} else if code == core.ExitPartial {
		status = "partial"
	}
	bus.Publish(core.Event{RunID: runID, Type: "action.done", Fields: map[string]any{
		"action": "setup", "status": status, "target": target,
	}})
	runID2 := runID
	env := core.NewEnvelope("setup", &runID2, data)
	if errPayload != nil {
		env.Fail(errPayload)
	} else if code == core.ExitPartial {
		if saveErr != nil {
			env.AddWarning("setup.persist_failed", "da thuc hien tren thiet bi nhung khong luu duoc project.yaml: "+saveErr.Error())
		} else {
			env.AddWarning("setup.partial", "setup hoan thanh mot phan - xem data de biet buoc nao chua xong")
		}
	}
	return env, code
}
