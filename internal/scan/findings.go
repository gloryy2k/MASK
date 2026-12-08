package scan

import "github.com/glory/mask/internal/mastg"

// staticFindings emits the checklist finding scan alone can determine
// (CONTRACTS §8 mastg table row: MASTG-TEST-0242, module=scan).
func staticFindings(m ManifestInfo) []mastg.Finding {
	status, rec := "fail", "Dinh nghia network_security_config voi pin-set cho domain nhay cam; khong de app chi dua vao he thong CA mac dinh."
	if m.NetworkSecurityConfig != nil && len(m.NetworkSecurityConfig.PinSets) > 0 {
		status, rec = "pass", ""
	}

	f, ok := mastg.NewFinding("MASTG-TEST-0242", "f-scan-0242-"+m.Package, status, "medium", "agent")
	if !ok {
		return nil
	}
	f.Recommendation = rec
	return []mastg.Finding{f}
}
