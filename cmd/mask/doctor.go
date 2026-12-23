package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/actions"
)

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

func runDoctor() error {
	env, code := actions.Doctor()
	if flagJSON {
		printJSON(env)
	} else {
		data, _ := env.Data.(map[string]any)
		results, _ := data["deps"].([]actions.DepResult)
		issues, _ := data["issues"].(int)
		printDoctorHuman(results, issues)
	}
	return exit(code)
}

func printDoctorHuman(results []actions.DepResult, issues int) {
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
