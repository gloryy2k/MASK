package report

import (
	"strings"
	"testing"

	"github.com/glory/mask/internal/mastg"
)

func sampleFindings() []mastg.Finding {
	fail, _ := mastg.NewFinding("MASTG-TEST-0242", "f-0001", "fail", "medium", "agent")
	pass, _ := mastg.NewFinding("MASTG-TEST-0244", "f-0002", "pass", "high", "human")
	fail.Masvs, pass.Masvs = "MASVS-NETWORK-2", "MASVS-NETWORK-2" // same control, mixed status
	return []mastg.Finding{fail, pass}
}

func TestBuildWorstStatusWins(t *testing.T) {
	r := Build("acme-banking-2026", sampleFindings())
	if r.MasvsSummary["MASVS-NETWORK-2"] != "fail" {
		t.Fatalf("control with one fail + one pass should summarize fail, got %+v", r.MasvsSummary)
	}
	if len(r.Checklist) != 1 || len(r.Checklist[0].Tests) != 2 {
		t.Fatalf("checklist should group both tests under one control: %+v", r.Checklist)
	}
}

func TestRenderMarkdownContainsFindings(t *testing.T) {
	r := Build("acme-banking-2026", sampleFindings())
	md := RenderMarkdown(r)
	if !strings.Contains(md, "MASVS-NETWORK-2") || !strings.Contains(md, "f-0001") || !strings.Contains(md, "f-0002") {
		t.Fatalf("markdown missing expected content:\n%s", md)
	}
}

func TestRenderHTMLEscapesFindingContent(t *testing.T) {
	findings := sampleFindings()
	findings[0].Recommendation = `<script>alert(1)</script>`
	r := Build("acme-banking-2026", findings)
	html, err := RenderHTML(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(html, "<script>alert(1)</script>") {
		t.Fatalf("recommendation containing a script tag must be escaped:\n%s", html)
	}
	if !strings.Contains(html, "&lt;script&gt;") {
		t.Fatalf("expected escaped script tag in html:\n%s", html)
	}
}
