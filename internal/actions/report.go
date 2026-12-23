package actions

import (
	"os"
	"path/filepath"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/report"
)

// Report renders findings.json into md|json|html (CONTRACTS §9 report).
// json/md/html all get written the same way the CLI always wrote them; the
// caller decides whether/how to print the envelope.
func Report(proj *core.ProjectConfig, dir, pkg, format string) (*core.Envelope, int) {
	findings, err := core.LoadFindings(dir)
	if err != nil {
		return failEnvelope("report", &core.Error{Code: "report.load_findings_failed", Msg: err.Error(), Where: "report"}, core.ExitGeneral)
	}

	rep := report.Build(proj.Name, findings)
	env := core.NewEnvelope("report", nil, nil)
	if proj.Target.Package != "" && proj.Target.Package != pkg {
		env.AddWarning("report.package_mismatch", "pkg truyen vao ("+pkg+") khac target.package cua project ("+proj.Target.Package+")")
	}

	switch format {
	case "json":
		env.Data = rep
		return env, core.ExitOK

	case "md", "html":
		var content string
		if format == "md" {
			content = report.RenderMarkdown(rep)
		} else {
			content, err = report.RenderHTML(rep)
			if err != nil {
				return failEnvelope("report", &core.Error{Code: "report.render_failed", Msg: err.Error(), Where: "report"}, core.ExitGeneral)
			}
		}
		path := filepath.Join(dir, "report."+format)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			return failEnvelope("report", &core.Error{Code: "report.write_failed", Msg: err.Error(), Where: "report"}, core.ExitGeneral)
		}
		env.Data = map[string]any{"path": path}
		return env, core.ExitOK

	default:
		return failEnvelope("report", &core.Error{
			Code: "report.bad_format", Msg: "format phai la md|json|html, nhan '" + format + "'", Where: "report",
		}, core.ExitUsage)
	}
}
