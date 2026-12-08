// Package report builds and renders `mask report` (CONTRACTS §8): it
// aggregates findings into a MASVS-level checklist and renders the same data
// model as md/json/html (CONTRACTS: "--format md|html render từ cùng data này").
package report

import (
	"sort"

	"github.com/glory/mask/internal/mastg"
)

// ChecklistEntry is one MASVS control's rollup (CONTRACTS §8).
type ChecklistEntry struct {
	Masvs  string   `json:"masvs"`
	Status string   `json:"status"`
	Tests  []string `json:"tests"`
}

// Report is the object `mask report --format json` returns as envelope data
// (CONTRACTS §8/§9).
type Report struct {
	Project      string            `json:"project"`
	MasvsSummary map[string]string `json:"masvs_summary"`
	Findings     []mastg.Finding   `json:"findings"`
	Checklist    []ChecklistEntry  `json:"checklist"`
}

// statusRank orders status worst-first for rolling many findings of the same
// MASVS control up into one summary status.
var statusRank = map[string]int{"na": 0, "pass": 1, "warn": 2, "fail": 3}

// Build aggregates findings per MASVS control: a control's overall status is
// its worst finding's status (fail > warn > pass > na).
func Build(project string, findings []mastg.Finding) Report {
	testsByMasvs := map[string][]string{}
	worst := map[string]string{}
	seenTest := map[string]bool{}

	for _, f := range findings {
		key := f.Masvs + "|" + f.MastgTest
		if !seenTest[key] {
			seenTest[key] = true
			testsByMasvs[f.Masvs] = append(testsByMasvs[f.Masvs], f.MastgTest)
		}
		if cur, ok := worst[f.Masvs]; !ok || statusRank[f.Status] > statusRank[cur] {
			worst[f.Masvs] = f.Status
		}
	}

	var masvsList []string
	for m := range worst {
		masvsList = append(masvsList, m)
	}
	sort.Strings(masvsList)

	r := Report{Project: project, Findings: findings, MasvsSummary: map[string]string{}}
	for _, m := range masvsList {
		r.MasvsSummary[m] = worst[m]
		tests := testsByMasvs[m]
		sort.Strings(tests)
		r.Checklist = append(r.Checklist, ChecklistEntry{Masvs: m, Status: worst[m], Tests: tests})
	}
	return r
}
