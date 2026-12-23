package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/actions"
	"github.com/glory/mask/internal/binmgr"
	"github.com/glory/mask/internal/certinstall"
	"github.com/glory/mask/internal/certutil"
	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
)

type setupOpts struct {
	caCertPath   string
	proxyAddr    string
	fridaVersion string
	fridaBinPath string // local already-extracted frida-server binary; "" = auto-download via binmgr.Download
	fridaPort    int
	approve      bool
}

func (o setupOpts) toActions(resolvedPort int) actions.SetupOpts {
	return actions.SetupOpts{
		CACertPath: o.caCertPath, ProxyAddr: o.proxyAddr, FridaVersion: o.fridaVersion,
		FridaBinPath: o.fridaBinPath, FridaPort: resolvedPort,
	}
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

func proxyPlanStepCLI(serial, desc, value string) core.StepFunc {
	return func() core.PlanStep {
		return core.PlanStep{Desc: desc, Capability: "device.wide.proxy", Gated: true,
			Argv: []string{"adb", "-s", serial, "shell", "settings", "put", "global", "http_proxy", value}}
	}
}

// setupSteps is the single place --plan's device-mutating argv preview is
// built (CONTRACTS §10 invariant 1) — the real run's argv is built the same
// way one level down, inside actions.Setup/certinstall/binmgr; this is only
// the human-facing dry-run mirror of it.
func setupSteps(serial string, o setupOpts, hash string, port int) []core.StepFunc {
	var steps []core.StepFunc
	steps = append(steps, ensureRootStep(serial))
	if o.fridaBinPath != "" {
		steps = append(steps, binmgr.Plan(serial, o.fridaBinPath, port)...)
	}
	steps = append(steps, certinstall.RemountPlan(serial, o.caCertPath, hash)...)
	if o.proxyAddr != "" {
		steps = append(steps, proxyPlanStepCLI(serial, "dat global proxy -> "+o.proxyAddr, o.proxyAddr))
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
	port := actions.ResolveFridaPort(o.fridaPort)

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

	lock, errResult := requireNoLiveDaemon("setup", dir)
	if errResult != nil {
		return errResult
	}
	defer lock.Release()

	audit, err := core.OpenAudit(dir)
	if err != nil {
		return emit("setup", nil, nil, &core.Error{Code: "setup.audit_failed", Msg: err.Error(), Where: "setup"}, core.ExitGeneral)
	}
	defer audit.Close()
	bus := core.NewBus(audit)
	gate := core.NewGate(bus, cliApprover{approve: o.approve}, &proj.Scope)

	env, code := actions.Setup(ctx, ex, bus, gate, core.ActorHuman, proj, dir, serial, o.toActions(port))
	if flagJSON {
		printJSON(env)
	} else {
		printHuman(env)
		if d, ok := env.Data.(map[string]any); ok {
			printSetupHuman(d)
		}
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
