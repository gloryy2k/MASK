package main

import (
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/report"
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
	if flagProject == "" {
		return emit("report", nil, nil, &core.Error{Code: "report.missing_project", Msg: "--project bat buoc", Where: "report"}, core.ExitUsage)
	}
	proj, dir, err := core.LoadProject(flagProject)
	if err != nil {
		return emit("report", nil, nil, &core.Error{Code: "report.project_not_found", Msg: err.Error(), Where: "report"}, core.ExitUsage)
	}
	findings, err := core.LoadFindings(dir)
	if err != nil {
		return emit("report", nil, nil, &core.Error{Code: "report.load_findings_failed", Msg: err.Error(), Where: "report"}, core.ExitGeneral)
	}

	rep := report.Build(flagProject, findings)
	env := core.NewEnvelope("report", nil, nil)
	if proj.Target.Package != "" && proj.Target.Package != pkg {
		env.AddWarning("report.package_mismatch", "pkg truyen vao ("+pkg+") khac target.package cua project ("+proj.Target.Package+")")
	}

	switch format {
	case "json":
		env.Data = rep
		if flagJSON {
			printJSON(env)
		} else {
			printHuman(env)
		}
		return exit(core.ExitOK)

	case "md", "html":
		var content string
		if format == "md" {
			content = report.RenderMarkdown(rep)
		} else {
			content, err = report.RenderHTML(rep)
			if err != nil {
				return emit("report", nil, nil, &core.Error{Code: "report.render_failed", Msg: err.Error(), Where: "report"}, core.ExitGeneral)
			}
		}
		path := filepath.Join(dir, "report."+format)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			return emit("report", nil, nil, &core.Error{Code: "report.write_failed", Msg: err.Error(), Where: "report"}, core.ExitGeneral)
		}
		env.Data = map[string]any{"path": path}
		if flagJSON {
			printJSON(env)
		} else {
			printHuman(env)
		}
		return exit(core.ExitOK)

	default:
		return emit("report", nil, nil, &core.Error{
			Code: "report.bad_format", Msg: "format phai la md|json|html, nhan '" + format + "'", Where: "report",
		}, core.ExitUsage)
	}
}
