package main

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/actions"
)

func newReportCmd() *cobra.Command {
	var format string
	cmd := &cobra.Command{
		Use:   "report <pkg>",
		Short: "Render findings.json thanh report (md|json|html)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runReport(args[0], format)
		},
	}
	cmd.Flags().StringVar(&format, "format", "md", "md|json|html")
	return cmd
}

func runReport(pkg, format string) error {
	proj, dir, errResult := requireProject("report")
	if errResult != nil {
		return errResult
	}

	env, code := actions.Report(proj, dir, pkg, format)
	if flagJSON {
		printJSON(env)
	} else {
		printHuman(env)
		if env.OK {
			switch format {
			case "json":
				b, _ := json.MarshalIndent(env.Data, "", "  ")
				fmt.Println(string(b))
			case "md", "html":
				data, _ := env.Data.(map[string]any)
				fmt.Printf("▶ written: %s\n", data["path"])
			}
		}
	}
	return exit(code)
}
