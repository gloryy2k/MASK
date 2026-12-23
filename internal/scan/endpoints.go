package scan

import (
	"regexp"
	"sort"

	"github.com/glory/mask/internal/dex"
)

// urlHostRe pulls the host out of one dex string pool entry that's a literal
// http(s):// URL (CONTRACTS §9 scan.endpoints).
var urlHostRe = regexp.MustCompile(`https?://([a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,})`)

// ExtractEndpointsFromDex finds candidate backend hosts referenced as literal
// http(s):// URLs in each dex file's real string pool (internal/dex) — not a
// substring grep over raw bytes, which could match a scheme prefix that
// happens to span two unrelated instructions. A dex file that fails to parse
// (corrupt, or not actually a dex despite the name) is skipped rather than
// failing the whole scan — multidex apps ship several of these and a
// malformed classesN.dex shouldn't block analysis of the rest.
func ExtractEndpointsFromDex(dexFiles [][]byte) []string {
	seen := map[string]bool{}
	var hosts []string
	for _, data := range dexFiles {
		strs, err := dex.Strings(data)
		if err != nil {
			continue
		}
		for _, s := range strs {
			for _, m := range urlHostRe.FindAllStringSubmatch(s, -1) {
				h := m[1]
				if !seen[h] {
					seen[h] = true
					hosts = append(hosts, h)
				}
			}
		}
	}
	sort.Strings(hosts)
	return hosts
}

// MergeEndpoints combines dex-literal hosts with NSC domain-config hosts
// (CONTRACTS §9: "endpoints là input host-scope cho tls-probe (lấy từ cả
// network_security_config.pin_sets)"), deduped and sorted.
func MergeEndpoints(sets ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, set := range sets {
		for _, h := range set {
			if h != "" && !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	sort.Strings(out)
	return out
}
