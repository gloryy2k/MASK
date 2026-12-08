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
	Bin  string
	Hint string
}

var doctorDeps = []depSpec{
	{"adb", "adb", "cai Android platform-tools, them vao PATH"},
	{"frida", "frida", "pip install frida-tools"},
	{"jadx", "jadx", "cai jadx (github.com/skylot/jadx), them vao PATH"},
	{"mitmproxy", "mitmdump", "pip install mitmproxy"},
	{"python3", "python3", "can cho frida-tools / mitmproxy"},
	{"openssl", "openssl", "can de tinh subject_hash_old cho 'mask setup' (cai system CA)"},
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
		if _, err := exec.LookPath(d.Bin); err == nil {
			present = true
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
