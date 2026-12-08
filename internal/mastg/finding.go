package mastg

import "time"

// Finding is the finding object written to findings.json / emitted as the
// `finding` event (CONTRACTS §8).
type Finding struct {
	ID             string   `json:"id"`
	MastgTest      string   `json:"mastg_test"`
	MastgTech      []string `json:"mastg_tech,omitempty"`
	Maswe          string   `json:"maswe,omitempty"`
	Masvs          string   `json:"masvs"`
	Title          string   `json:"title"`
	Status         string   `json:"status"` // fail | pass | warn | na
	Severity       string   `json:"severity"`
	Confidence     string   `json:"confidence"`
	Actor          string   `json:"actor"` // human | agent
	Host           string   `json:"host,omitempty"`
	Evidence       []string `json:"evidence,omitempty"`
	Recommendation string   `json:"recommendation,omitempty"`
	CreatedAt      string   `json:"created_at"`
}

// NewFinding fills a Finding's curated fields (title/masvs/maswe/tech/
// severity) from the MASTG map, so callers only set what's specific to this
// run. Returns ok=false for an unknown test id — never silently invents one.
func NewFinding(testID, id, status, confidence, actor string) (Finding, bool) {
	e, ok := Lookup(testID)
	if !ok {
		return Finding{}, false
	}
	return Finding{
		ID: id, MastgTest: e.Test, MastgTech: e.Tech, Maswe: e.Maswe, Masvs: e.Masvs,
		Title: e.Title, Status: status, Severity: e.Severity, Confidence: confidence,
		Actor: actor, CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}, true
}
