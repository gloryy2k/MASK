package scan

import (
	"regexp"
	"sort"
)

// shortcut: hostnames are found by regex over raw dex bytes (URL literals
// are stored mostly as plain ASCII in the dex string pool), not by parsing
// the dex string pool properly. Misses hosts built by string concatenation
// at runtime; can't false-positive on garbage bytes because it requires a
// literal "http(s)://" scheme prefix. Upgrade to dex string-pool parsing if
// an app's endpoints aren't literal.
var urlHostRe = regexp.MustCompile(`https?://([a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,})`)

// ExtractEndpointsFromDex finds candidate backend hosts referenced as literal
// http(s):// URLs in raw dex bytes (CONTRACTS §9 scan.endpoints — the input
// tls-probe host-scopes against).
func ExtractEndpointsFromDex(dex []byte) []string {
	matches := urlHostRe.FindAllSubmatch(dex, -1)
	seen := map[string]bool{}
	var hosts []string
	for _, m := range matches {
		h := string(m[1])
		if !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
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
