package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/actions"
	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
)

type teardownOpts struct {
	revertCert, revertProxy bool
	approve                 bool
}

func newTeardownCmd() *cobra.Command {
	var o teardownOpts
	cmd := &cobra.Command{
		Use:   "teardown",
		Short: "Detach + kill frida-server + hoan nguyen cert/proxy neu duoc yeu cau",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runTeardown(device.RealExecutor{}, o)
		},
	}
	cmd.Flags().BoolVar(&o.revertCert, "revert-cert", false, "go system CA da cai o 'mask setup' (gated)")
	cmd.Flags().BoolVar(&o.revertProxy, "revert-proxy", false, "tat global proxy da dat o 'mask setup' (gated)")
	cmd.Flags().BoolVar(&o.approve, "approve", false, "duyet truoc hanh dong device-wide (cert, proxy) cho lan chay nay")
	return cmd
}

func runTeardown(ex device.Executor, o teardownOpts) error {
	proj, dir, errResult := requireProject("teardown")
	if errResult != nil {
		return errResult
	}
	serial, errResult := requireDevice("teardown", proj)
	if errResult != nil {
		return errResult
	}
	lock, errResult := requireNoLiveDaemon("teardown", dir)
	if errResult != nil {
		return errResult
	}
	defer lock.Release()

	audit, err := core.OpenAudit(dir)
	if err != nil {
		return emit("teardown", nil, nil, &core.Error{Code: "teardown.audit_failed", Msg: err.Error(), Where: "teardown"}, core.ExitGeneral)
	}
	defer audit.Close()
	bus := core.NewBus(audit)
	gate := core.NewGate(bus, cliApprover{approve: o.approve}, &proj.Scope)
	env, code := actions.Teardown(context.Background(), ex, actions.TeardownOpts{RevertCert: o.revertCert, RevertProxy: o.revertProxy},
		core.ActorHuman, proj, dir, serial, bus, gate)
	if flagJSON {
		printJSON(env)
	} else {
		printHuman(env)
		if data, ok := env.Data.(map[string]any); ok {
			fmt.Printf("▶ frida_killed=%v reverted=%v\n", data["frida_killed"], data["reverted"])
		}
	}
	return exit(code)
}
