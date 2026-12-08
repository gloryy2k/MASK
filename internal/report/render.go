package report

import (
	"fmt"
	"html/template"
	"strings"
)

// RenderMarkdown renders the same Report data as Markdown (CONTRACTS §8:
// "--format md|html render từ cùng data này").
func RenderMarkdown(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# MASK report — %s\n\n", r.Project)

	b.WriteString("## MASVS summary\n\n")
	for _, c := range r.Checklist {
		fmt.Fprintf(&b, "- **%s**: %s (%s)\n", c.Masvs, c.Status, strings.Join(c.Tests, ", "))
	}

	b.WriteString("\n## Findings\n\n")
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "### %s — %s (%s / %s)\n\n", f.ID, f.Title, f.Status, f.Severity)
		fmt.Fprintf(&b, "- MASTG: %s · MASVS: %s", f.MastgTest, f.Masvs)
		if f.Maswe != "" {
			fmt.Fprintf(&b, " · MASWE: %s", f.Maswe)
		}
		b.WriteString("\n")
		if f.Host != "" {
			fmt.Fprintf(&b, "- Host: %s\n", f.Host)
		}
		if f.Recommendation != "" {
			fmt.Fprintf(&b, "- Khuyen nghi: %s\n", f.Recommendation)
		}
		if len(f.Evidence) > 0 {
			fmt.Fprintf(&b, "- Evidence: %s\n", strings.Join(f.Evidence, ", "))
		}
		b.WriteString("\n")
	}
	return b.String()
}

var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"join": func(ss []string) string { return strings.Join(ss, ", ") },
}).Parse(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>MASK report — {{.Project}}</title></head>
<body>
<h1>MASK report — {{.Project}}</h1>
<h2>MASVS summary</h2>
<ul>
{{range .Checklist}}<li><b>{{.Masvs}}</b>: {{.Status}} ({{join .Tests}})</li>
{{end}}</ul>
<h2>Findings</h2>
{{range .Findings}}<h3>{{.ID}} — {{.Title}} ({{.Status}} / {{.Severity}})</h3>
<p>MASTG: {{.MastgTest}} · MASVS: {{.Masvs}}{{if .Maswe}} · MASWE: {{.Maswe}}{{end}}</p>
{{if .Host}}<p>Host: {{.Host}}</p>{{end}}
{{if .Recommendation}}<p>Khuyen nghi: {{.Recommendation}}</p>{{end}}
{{if .Evidence}}<p>Evidence: {{join .Evidence}}</p>{{end}}
{{end}}
</body></html>
`))

// RenderHTML renders the same Report data as HTML, auto-escaped via
// html/template (findings can include target-derived strings — host names,
// recommendations referencing them — so this must never be raw string concat).
func RenderHTML(r Report) (string, error) {
	var b strings.Builder
	if err := htmlTmpl.Execute(&b, r); err != nil {
		return "", err
	}
	return b.String(), nil
}
