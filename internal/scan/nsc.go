package scan

import "github.com/glory/mask/internal/axml"

// PinSet is one domain's certificate pin-set (CONTRACTS §9 scan.manifest.network_security_config).
type PinSet struct {
	Domain string   `json:"domain"`
	Pins   []string `json:"pins"`
}

// NSCInfo is network_security_config.xml's relevant content (CONTRACTS §9).
type NSCInfo struct {
	Present            bool            `json:"present"`
	CleartextPerDomain map[string]bool `json:"cleartext_per_domain,omitempty"`
	TrustUserAnchors   bool            `json:"trust_user_anchors"`
	PinSets            []PinSet        `json:"pin_sets,omitempty"`
}

// ParseNetworkSecurityConfig decodes a compiled res/xml/network_security_config.xml.
// Domains are read from <domain> CDATA text; pins from <pin> CDATA text within
// the same <domain-config> block. Nesting is reconstructed from axml.Element.Depth
// (no full DOM — matches how the rest of this package stays "mỏng, không dep").
func ParseNetworkSecurityConfig(data []byte) (NSCInfo, error) {
	doc, err := axml.Parse(data)
	if err != nil {
		return NSCInfo{}, err
	}
	info := NSCInfo{Present: true, CleartextPerDomain: map[string]bool{}}

	activeDepth := -1
	activeCleartext := false
	var curDomains, curPins []string

	flush := func() {
		for _, d := range curDomains {
			if len(curPins) > 0 {
				info.PinSets = append(info.PinSets, PinSet{Domain: d, Pins: append([]string(nil), curPins...)})
			}
		}
		curDomains, curPins = nil, nil
	}

	for _, el := range doc.Elements {
		if activeDepth >= 0 && el.Depth <= activeDepth {
			flush()
			activeDepth = -1
		}
		switch el.Name {
		case "domain-config":
			activeDepth = el.Depth
			activeCleartext = false
			if a, ok := el.Attr("cleartextTrafficPermitted"); ok {
				activeCleartext = a.Bool()
			}
		case "domain":
			if activeDepth >= 0 && el.Text != "" {
				info.CleartextPerDomain[el.Text] = activeCleartext
				curDomains = append(curDomains, el.Text)
			}
		case "pin":
			if activeDepth >= 0 && el.Text != "" {
				digest := "sha256"
				if a, ok := el.Attr("digest"); ok && a.String() != "" {
					digest = a.String()
				}
				curPins = append(curPins, digest+"/"+el.Text)
			}
		case "certificates":
			if a, ok := el.Attr("src"); ok && a.String() == "user" {
				info.TrustUserAnchors = true
			}
		}
	}
	flush()
	return info, nil
}
