package modes

import "github.com/glory/mask/internal/device"

// feasible reports whether a single "needs" entry is satisfiable on the
// probed device. CONTRACTS §4: "mode engine lọc mode khả thi theo capability
// có confidence >= medium; cái unknown → hỏi/ghi đè, không tự loại" — so this
// only excludes a need that's confidently absent; unknown/low-confidence
// signals never remove a mode from the ladder.
func feasible(need string, cap device.Capability) bool {
	switch need {
	case "root":
		if cap.Root.Confidence == device.ConfidenceHigh || cap.Root.Confidence == device.ConfidenceMedium {
			v, _ := cap.Root.Value.(string)
			return v != "" && v != "none"
		}
		return true
	case "zygisk":
		if cap.Zygisk.Confidence == device.ConfidenceHigh || cap.Zygisk.Confidence == device.ConfidenceMedium {
			v, _ := cap.Zygisk.Value.(string)
			return v == "on" || v == "zygisknext"
		}
		return true
	case "frida":
		// Tool-level requirement (frida client/server available), not a
		// device signal — binmgr/setup already gate on this before the mode
		// engine ever runs, so a mode is never excluded for it here.
		return true
	default:
		// Unknown need name: don't silently drop a mode over a typo in
		// module.yaml; let it be tried and fail loudly if it truly can't run.
		return true
	}
}

// SelectLadder returns mod.Modes feasible on cap, already sorted by ascending
// rung (LoadModule sorts once at load time; this just filters).
func SelectLadder(mod *Module, cap device.Capability) []Mode {
	var out []Mode
	for _, m := range mod.Modes {
		ok := true
		for _, need := range m.Needs {
			if !feasible(need, cap) {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, m)
		}
	}
	return out
}
