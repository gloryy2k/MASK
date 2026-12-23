package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/actions"
	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
	"github.com/glory/mask/internal/scan"
)

func newScanCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "scan <pkg>",
		Short: "Triage tinh: manifest + endpoint + framework + RASP/integrity (khong sua doi thiet bi)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(device.RealExecutor{}, args[0])
		},
	}
}

func runScan(ex device.Executor, pkg string) error {
	proj, dir, errResult := requireProject("scan")
	if errResult != nil {
		return errResult
	}
	serial, errResult := requireDevice("scan", proj)
	if errResult != nil {
		return errResult
	}

	audit, err := core.OpenAudit(dir)
	if err != nil {
		return emit("scan", nil, nil, &core.Error{Code: "scan.audit_failed", Msg: err.Error(), Where: "scan"}, core.ExitGeneral)
	}
	defer audit.Close()
	bus := core.NewBus(audit)
	gate := core.NewGate(bus, cliApprover{}, &proj.Scope)

	env, code := actions.Scan(context.Background(), ex, gate, core.ActorHuman, dir, serial, pkg)
	if flagJSON {
		printJSON(env)
	} else {
		printHuman(env)
		if env.OK {
			if result, ok := env.Data.(scan.Result); ok {
				printScanHuman(result)
			}
		}
	}
	return exit(code)
}

func printScanHuman(r scan.Result) {
	fmt.Printf("▶ apk sha256=%s size=%d splits=%v\n", r.Apk.SHA256, r.Apk.Size, r.Apk.Splits)
	fmt.Printf("▶ manifest pkg=%s debuggable=%v cleartext=%v\n", r.Manifest.Package, r.Manifest.Debuggable, r.Manifest.Cleartext)
	if len(r.Manifest.Exported) > 0 {
		fmt.Printf("  exported: %v\n", r.Manifest.Exported)
	}
	if r.Manifest.NetworkSecurityConfig != nil {
		fmt.Printf("  network_security_config: trust_user_anchors=%v cleartext_per_domain=%v\n",
			r.Manifest.NetworkSecurityConfig.TrustUserAnchors, r.Manifest.NetworkSecurityConfig.CleartextPerDomain)
	}
	fmt.Printf("▶ framework kind=%s coverage=%s\n", r.Framework.Kind, r.Framework.Coverage)
	fmt.Printf("▶ endpoints: %v\n", r.Endpoints)
	rasp := "none"
	if r.Hardening.RASP != nil {
		rasp = *r.Hardening.RASP
	}
	fmt.Printf("▶ hardening rasp=%s play_integrity=%q\n", rasp, r.Hardening.PlayIntegrity)
}
