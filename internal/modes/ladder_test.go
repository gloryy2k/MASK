package modes

import (
	"testing"

	"github.com/glory/mask/internal/device"
)

func TestSelectLadderExcludesConfidentlyAbsentRoot(t *testing.T) {
	mod := &Module{Modes: []Mode{
		{ID: "frida-multi", Rung: 1, Needs: []string{"frida"}},
		{ID: "zygisk-trustmgr", Rung: 2, Needs: []string{"root", "zygisk"}},
	}}
	cap := device.Capability{
		Root:   device.Signal{Value: "none", Confidence: device.ConfidenceHigh},
		Zygisk: device.Signal{Value: nil, Confidence: device.ConfidenceUnknown},
	}
	got := SelectLadder(mod, cap)
	if len(got) != 1 || got[0].ID != "frida-multi" {
		t.Fatalf("want only frida-multi (root confidently absent), got %+v", got)
	}
}

func TestSelectLadderKeepsUnknownConfidence(t *testing.T) {
	mod := &Module{Modes: []Mode{
		{ID: "zygisk-trustmgr", Rung: 2, Needs: []string{"root", "zygisk"}},
	}}
	cap := device.Capability{
		Root:   device.Signal{Value: nil, Confidence: device.ConfidenceUnknown},
		Zygisk: device.Signal{Value: nil, Confidence: device.ConfidenceUnknown},
	}
	got := SelectLadder(mod, cap)
	if len(got) != 1 {
		t.Fatalf("unknown confidence must not exclude a mode (CONTRACTS §4), got %+v", got)
	}
}

func TestSelectLadderKeepsConfidentlyPresentRoot(t *testing.T) {
	mod := &Module{Modes: []Mode{
		{ID: "zygisk-trustmgr", Rung: 2, Needs: []string{"root", "zygisk"}},
	}}
	cap := device.Capability{
		Root:   device.Signal{Value: "magisk", Confidence: device.ConfidenceHigh},
		Zygisk: device.Signal{Value: "on", Confidence: device.ConfidenceMedium},
	}
	got := SelectLadder(mod, cap)
	if len(got) != 1 {
		t.Fatalf("want mode kept when root+zygisk confidently present, got %+v", got)
	}
}
