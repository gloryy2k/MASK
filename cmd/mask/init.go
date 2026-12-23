package main

import (
	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/actions"
	"github.com/glory/mask/internal/core"
)

func newInitCmd() *cobra.Command {
	var pkg string
	cmd := &cobra.Command{
		Use:   "init <name>",
		Short: "Tao project + scope (self-attest), truoc moi lenh cham thiet bi",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runInit(args[0], pkg, flagDevice)
		},
	}
	cmd.Flags().StringVar(&pkg, "package", "", "package app duoc test (bat buoc)")
	_ = cmd.MarkFlagRequired("package")
	return cmd
}

func runInit(name, pkg, device string) error {
	env, code := actions.Init(name, pkg, device, core.ActorHuman)
	if flagJSON {
		printJSON(env)
	} else {
		printHuman(env)
	}
	return exit(code)
}
