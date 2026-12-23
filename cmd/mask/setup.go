package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/binmgr"
	"github.com/glory/mask/internal/certinstall"
	"github.com/glory/mask/internal/certutil"
	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
	"github.com/glory/mask/internal/safety"
)

type setupOpts struct {
	caCertPath   string
	proxyAddr    string
	fridaVersion string
	fridaBinPath string // local already-extracted frida-server binary; "" = auto-download via binmgr.Download
	fridaPort    int
	approve      bool
}

func newSetupCmd() *cobra.Command {
	var o setupOpts
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Probe + frida-server + CA system cert (gated) + proxy (gated) — emulator x86_64 (remount) o v0.1",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSetup(device.RealExecutor{}, o)
		},
	}
	cmd.Flags().StringVar(&o.caCertPath, "ca-cert", "", "duong dan PEM (Burp/mitmproxy CA) de cai lam system cert (bat buoc)")
	cmd.Flags().StringVar(&o.proxyAddr, "proxy-addr", "", "dia chi proxy host:port de dat global proxy (vd 10.0.2.2:8080 cho emulator); rong = bo qua buoc proxy")
	cmd.Flags().StringVar(&o.fridaVersion, "frida-version", "16.4.1", "version frida-server (phai khop frida client)")
	cmd.Flags().StringVar(&o.fridaBinPath, "frida-server-bin", "", "duong dan frida-server da giai nen tren host; rong = tu tai tu GitHub release (cache tai ~/.mask/cache/frida-server)")
	cmd.Flags().IntVar(&o.fridaPort, "frida-port", 0, "port frida-server tren 127.0.0.1 (0 = tu chon)")
	cmd.Flags().BoolVar(&o.approve, "approve", false, "duyet truoc hanh dong device-wide (cert, proxy) cho lan chay nay")
	_ = cmd.MarkFlagRequired("ca-cert")
	return cmd
}

// resolveFridaPort: a fixed non-zero port the caller picked, else a
// time-derived one. Random/non-reproducible by design (CLAUDE.md: random
// port) — --plan previews "what would run now", not a promise across runs.
func resolveFridaPort(requested int) int {
	if requested != 0 {
		return requested
	}
	return 41000 + int(time.Now().Unix()%5000)
}

// ensureRootStep restarts adbd as root (no-op if already root). Needed
// before every remount/push/shell step below: v0.1 emulator images are
// userdebug/eng with no `su` binary at all (found during the W0 spike) —
// `adb root` is how the shell itself becomes root. Not gated: it only
// affects the adb<->adbd link, not the device's own state.
func ensureRootStep(serial string) core.StepFunc {
	return func() core.PlanStep {
		return core.PlanStep{Desc: "dam bao adbd chay quyen root (adb root)",
			Argv: []string{"adb", "-s", serial, "root"}}
	}
}

func proxyPlanStep(serial, desc, value string) core.StepFunc {
	return func() core.PlanStep {
		return core.PlanStep{Desc: desc, Capability: "device.wide.proxy", Gated: true,
			Argv: []string{"adb", "-s", serial, "shell", "settings", "put", "global", "http_proxy", value}}
	}
}

// setupSteps is the single place setup's device-mutating argv is built, for
// BOTH --plan preview and real execution (CONTRACTS §10 invariant 1).
func setupSteps(serial string, o setupOpts, hash string, port int) []core.StepFunc {
	var steps []core.StepFunc
	steps = append(steps, ensureRootStep(serial))
	if o.fridaBinPath != "" {
		steps = append(steps, binmgr.Plan(serial, o.fridaBinPath, port)...)
	}
	steps = append(steps, certinstall.RemountPlan(serial, o.caCertPath, hash)...)
	if o.proxyAddr != "" {
		steps = append(steps, proxyPlanStep(serial, "dat global proxy -> "+o.proxyAddr, o.proxyAddr))
	}
	return steps
}

func runSetup(ex device.Executor, o setupOpts) error {
	proj, dir, errResult := requireProject("setup")
	if errResult != nil {
		return errResult
	}
	serial, errResult := requireDevice("setup", proj)
	if errResult != nil {
		return errResult
	}

	ctx := context.Background()
	port := resolveFridaPort(o.fridaPort)

	// --plan: build + print steps, touch nothing (not even the host-side
	// cert hash needs a real device, but it DOES need --ca-cert to exist).
	if flagPlan {
		hash, hashErr := certutil.SubjectHashOld(ctx, o.caCertPath)
		if hashErr != nil {
			return emit("setup", nil, nil, &core.Error{
				Code: "setup.cert_hash_failed", Msg: hashErr.Error(), Where: "setup",
				Hint: "kiem tra --ca-cert la file PEM hop le va openssl co trong PATH",
			}, core.ExitGeneral)
		}
		plan := core.BuildPlan("setup", setupSteps(serial, o, hash, port)...)
		plan.DryRun = true
		if flagJSON {
			printJSON(&core.Envelope{SchemaVersion: core.SchemaVersion, Command: "setup", OK: true, Data: plan, Warnings: []core.Warning{}})
		} else {
			printPlanHuman(plan)
		}
		return exit(core.ExitOK)
	}

	audit, err := core.OpenAudit(dir)
	if err != nil {
		return emit("setup", nil, nil, &core.Error{Code: "setup.audit_failed", Msg: err.Error(), Where: "setup"}, core.ExitGeneral)
	}
	defer audit.Close()
	bus := core.NewBus(audit)
	gate := core.NewGate(bus, cliApprover{approve: o.approve}, &proj.Scope)

	runID := time.Now().UTC().Format("20060102T150405")
	target := "device:" + serial
	started := time.Now()

	bus.Publish(core.Event{RunID: runID, Project: flagProject, Actor: core.ActorHuman, Type: "action.started",
		Fields: map[string]any{"action": "setup", "target": serial}})

	data := map[string]any{}
	n, total := 0, 5
	step := func(name, status string) {
		n++
		bus.Publish(core.Event{RunID: runID, Project: flagProject, Actor: core.ActorHuman, Type: "step",
			Fields: map[string]any{"i": n, "n": total, "name": name, "status": status}})
	}

	step("probe device", "running")
	cap := device.Probe(ctx, ex, serial)
	data["probe"] = cap
	step("probe device", "ok")

	if cap.Kind != "emulator" {
		return finishSetup(bus, runID, target, data, started, &core.Error{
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
	step("adb root", statusOf(rootErr == nil))

	// Step 3: frida-server (not gated — CONTRACTS §9 setup only gates cert/proxy).
	step("frida-server", "running")
	fridaInfo := map[string]any{"version": o.fridaVersion, "abi": cap.ABI.Value, "running": false}
	fridaOK := false
	fridaBinPath := o.fridaBinPath
	// o.fridaVersion == "" means "don't even try auto-download" (as well as
	// not knowing what to download) — the --frida-version flag always has a
	// default via cobra, so a real CLI run never hits this; it's what keeps
	// setupOpts{} built directly in tests from making a real network call.
	if fridaBinPath == "" && o.fridaVersion != "" {
		if abi, ok := cap.ABI.Value.(string); ok && abi != "" {
			if cacheDir, cerr := binmgr.CacheDir(); cerr == nil {
				if p, derr := binmgr.Download(ctx, cacheDir, o.fridaVersion, abi); derr == nil {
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
		}, binmgr.Plan(serial, fridaBinPath, port)...)
		if runErr != nil {
			fridaInfo["note"] = "push/run frida-server loi: " + runErr.Error()
		} else {
			fridaInfo["port"] = port
			fridaInfo["running"] = true
			fridaOK = true
			proj.LastSetup.FridaPort = port
		}
	}
	data["frida"] = fridaInfo
	step("frida-server", statusOf(fridaOK))

	// Step 4: cert install (GATED, device-wide — one approval per step, no batch).
	step("install system CA", "running")
	certInfo := map[string]any{"installed": false, "method": "remount", "verified": false}
	hash, hashErr := certutil.SubjectHashOld(ctx, o.caCertPath)
	if hashErr != nil {
		certInfo["error"] = hashErr.Error()
		data["cert"] = certInfo
		step("install system CA", "error")
		_ = proj.Save(dir)
		return finishSetup(bus, runID, target, data, started, &core.Error{
			Code: "setup.cert_hash_failed", Msg: hashErr.Error(), Where: "setup",
			Hint: "kiem tra --ca-cert la file PEM hop le va openssl co trong PATH",
		}, core.ExitGeneral)
	}
	remote := certinstall.RemotePath(hash)
	certErr := runGatedSteps(ctx, gate, core.ActorHuman, target, "cai system CA ("+remote+")",
		certinstall.RemountPlan(serial, o.caCertPath, hash), func(s core.PlanStep) error {
			_, _, e := ex.Exec(ctx, s.Argv)
			return e
		})
	if certErr != nil {
		certInfo["error"] = certErr.Error()
		data["cert"] = certInfo
		step("install system CA", "denied")
		_ = proj.Save(dir)
		code := core.ExitGeneral
		if errors.Is(certErr, core.ErrDenied) {
			code = core.ExitDenied
		}
		return finishSetup(bus, runID, target, data, started, &core.Error{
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
	proj.LastSetup.CertHash = hash
	proj.LastSetup.CertRemotePath = remote

	// Step 5: proxy (GATED, device-wide).
	step("proxy", "running")
	proxyInfo := map[string]any{"addr": o.proxyAddr, "on": false}
	if o.proxyAddr == "" {
		proxyInfo["note"] = "bo qua: khong truyen --proxy-addr"
		data["proxy"] = proxyInfo
		step("proxy", "skipped")
	} else {
		proxyErr := runGatedSteps(ctx, gate, core.ActorHuman, target, "proxy",
			[]core.StepFunc{proxyPlanStep(serial, "dat global proxy -> "+o.proxyAddr, o.proxyAddr)},
			func(s core.PlanStep) error {
				_, _, e := ex.Exec(ctx, s.Argv)
				return e
			})
		if proxyErr != nil {
			proxyInfo["error"] = proxyErr.Error()
			data["proxy"] = proxyInfo
			step("proxy", "denied")
			_ = proj.Save(dir)
			code := core.ExitGeneral
			if errors.Is(proxyErr, core.ErrDenied) {
				code = core.ExitDenied
			}
			return finishSetup(bus, runID, target, data, started, &core.Error{
				Code: "setup.proxy_denied", Msg: proxyErr.Error(), Where: "setup",
			}, code)
		}
		proxyInfo["on"] = true
		data["proxy"] = proxyInfo
		step("proxy", "ok")
		proj.LastSetup.ProxyAddr = o.proxyAddr
	}

	_ = proj.Save(dir)

	partial := !fridaOK || certInfo["verified"] != true
	if partial {
		return finishSetup(bus, runID, target, data, started, nil, core.ExitPartial)
	}
	return finishSetup(bus, runID, target, data, started, nil, core.ExitOK)
}

func statusOf(ok bool) string {
	if ok {
		return "ok"
	}
	return "skipped"
}

func finishSetup(bus *core.Bus, runID, target string, data map[string]any, started time.Time, errPayload *core.Error, code int) error {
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
		env.AddWarning("setup.partial", "setup hoan thanh mot phan - xem data de biet buoc nao chua xong")
	}
	if flagJSON {
		printJSON(env)
	} else {
		printHuman(env)
		printSetupHuman(data)
	}
	return exit(code)
}

// printSetupHuman shows the step results CONTRACTS §1 requires the tty
// channel to carry on its own (no command may be JSON-only) — printHuman's
// generic ok/error line alone would hide whether frida/cert/proxy actually
// came up.
func printSetupHuman(data map[string]any) {
	if cap, ok := data["probe"].(device.Capability); ok {
		fmt.Printf("▶ probe: kind=%s abi=%v android_api=%v\n", cap.Kind, cap.ABI.Value, cap.AndroidAPI.Value)
	}
	if frida, ok := data["frida"].(map[string]any); ok {
		fmt.Printf("▶ frida: version=%v abi=%v running=%v port=%v\n", frida["version"], frida["abi"], frida["running"], frida["port"])
		if note, ok := frida["note"].(string); ok && note != "" {
			fmt.Printf("  note: %s\n", note)
		}
	}
	if cert, ok := data["cert"].(map[string]any); ok {
		fmt.Printf("▶ cert: method=%v installed=%v verified=%v hash=%v\n", cert["method"], cert["installed"], cert["verified"], cert["hash"])
		if note, ok := cert["note"].(string); ok && note != "" {
			fmt.Printf("  note: %s\n", note)
		}
		if errMsg, ok := cert["error"].(string); ok && errMsg != "" {
			fmt.Printf("  error: %s\n", errMsg)
		}
	}
	if proxy, ok := data["proxy"].(map[string]any); ok {
		fmt.Printf("▶ proxy: addr=%v on=%v\n", proxy["addr"], proxy["on"])
		if note, ok := proxy["note"].(string); ok && note != "" {
			fmt.Printf("  note: %s\n", note)
		}
	}
}
