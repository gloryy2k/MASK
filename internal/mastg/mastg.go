// Package mastg holds the MASVS → MASWE → MASTG map (CONTRACTS §8) and the
// Finding type every module/scan/report shares. v2 atomic test ids only
// (CLAUDE.md: "MASTG map dùng id v2 ... không dùng id v1"). This table is
// curated data (PLAN.md: "bảng map (dữ liệu bạn curate)") — it only has the
// entries CONTRACTS itself specifies; growing it is a content task, not an
// architecture one.
package mastg

// Entry is one row of the MASVS→MASWE→MASTG map (CONTRACTS §8).
type Entry struct {
	Test     string   `json:"test"`
	Title    string   `json:"title"`
	Maswe    string   `json:"maswe"`
	Masvs    string   `json:"masvs"`
	Tech     []string `json:"tech,omitempty"`
	Module   string   `json:"module"`
	Severity string   `json:"severity"`
}

// table is the curated v2 map (CONTRACTS §8 example rows).
var table = map[string]Entry{
	"MASTG-TEST-0244": {
		Test: "MASTG-TEST-0244", Title: "Missing Certificate Pinning in Network Traffic",
		Maswe: "MASWE-0047", Masvs: "MASVS-NETWORK-2", Tech: []string{"MASTG-TECH-0098"},
		Module: "ssl-unpin", Severity: "high",
	},
	"MASTG-TEST-0242": {
		Test: "MASTG-TEST-0242", Title: "Missing Certificate Pinning in Network Security Configuration",
		Maswe: "MASWE-0047", Masvs: "MASVS-NETWORK-2",
		Module: "scan", Severity: "medium",
	},
}

// Lookup returns the curated entry for a MASTG v2 test id.
func Lookup(testID string) (Entry, bool) {
	e, ok := table[testID]
	return e, ok
}
