package main

import (
	"fmt"
	"os/exec"

	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/core"
)

// depSpec is one host-side dependency doctor checks for. W1 only checks the
// host (adb/frida/jadx/mitmproxy clients) — it never touches a device
// (CLAUDE.md: "Không chạm thiết bị ở W1"); frida-server-on-device belongs to
// `mask devices` (W2+).
type depSpec struct {
	Name string
	// Bins are candidate binary names tried in order (first found wins) —
	// e.g. python3 isn't on PATH as "python3" on a lot of Windows installs,
	// only as "python", while Linux/macOS usually have both.
	Bins []string
	Hint string
}

var doctorDeps = []depSpec{
	{"adb", []string{"adb"}, "cai Android platform-tools, them vao PATH"},
	{"frida", []string{"frida"}, "pip install frida-tools"},
	{"jadx", []string{"jadx"}, "cai jadx (github.com/skylot/jadx), them vao PATH"},
	{"mitmproxy", []string{"mitmdump"}, "pip install mitmproxy"},
	{"python3", []string{"python3", "python"}, "can cho frida-tools / mitmproxy"},
	{"openssl", []string{"openssl"}, "can de tinh subject_hash_old cho 'mask setup' (cai system CA)"},
}

type depResult struct {
	Name     string `json:"name"`
	Required bool   `json:"required"`
	Present  bool   `json:"present"`
	Version  string `json:"version,omitempty"`
	Hint     string `json:"hint,omitempty"`
}

func newDoctorCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Kiem dependency tren may host (khong cham thiet bi)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDoctor()
		},
	}
}

// runDoctor never publishes a bus event — CONTRACTS §9 doctor: "Không event".
func runDoctor() error {
	results := make([]depResult, 0, len(doctorDeps))
	issues := 0
	for _, d := range doctorDeps {
		present := false
		for _, bin := range d.Bins {
			if _, err := exec.LookPath(bin); err == nil {
				present = true
				break
			}
		}
		r := depResult{Name: d.Name, Required: true, Present: present}
		if !present {
			r.Hint = d.Hint
			issues++
		}
		results = append(results, r)
	}

	data := map[string]any{"deps": results, "issues": issues}
	code := core.ExitOK
	if issues > 0 {
		code = core.ExitUsage
	}

	if flagJSON {
		printJSON(core.NewEnvelope("doctor", nil, data))
	} else {
		printDoctorHuman(results, issues)
	}
	return exit(code)
}

func printDoctorHuman(results []depResult, issues int) {
	for _, r := range results {
		mark, hint := "✓", ""
		if !r.Present {
			mark, hint = "✗", "  hint: "+r.Hint
		}
		fmt.Printf("%s %s%s\n", mark, r.Name, hint)
	}
	if issues == 0 {
		fmt.Println("✓ doctor: tat ca dependency da san sang")
	} else {
		fmt.Printf("✗ doctor: thieu %d dependency\n", issues)
	}
}
