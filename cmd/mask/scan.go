package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
	"github.com/glory/mask/internal/scan"
)

func newScanCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "scan <pkg>",
		Short: "Triage tinh: manifest + endpoint + framework + RASP/integrity (khong sua doi thiet bi)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(device.RealExecutor{}, args[0])
		},
	}
}

// pmPath runs `pm path <pkg>` and splits base.apk from the ABI/density
// splits (CONTRACTS §9: must merge every split before looking for native
// libs/framework markers — those live in the split, not base.apk alone).
func pmPath(ctx context.Context, ex device.Executor, serial, pkg string) (base string, splits []string, err error) {
	out, _, e := ex.Exec(ctx, []string{"adb", "-s", serial, "shell", "pm", "path", pkg})
	if e != nil {
		return "", nil, e
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "package:"))
		if line == "" {
			continue
		}
		if strings.HasSuffix(line, "/base.apk") {
			base = line
		} else {
			splits = append(splits, line)
		}
	}
	if base == "" {
		return "", nil, fmt.Errorf("khong tim thay base.apk cho %s (pm path rong hoac app chua cai)", pkg)
	}
	return base, splits, nil
}

func pullApk(ctx context.Context, ex device.Executor, serial, remote, destDir string) (string, error) {
	local := filepath.Join(destDir, filepath.Base(remote))
	if _, _, err := ex.Exec(ctx, []string{"adb", "-s", serial, "pull", remote, local}); err != nil {
		return "", err
	}
	return local, nil
}

func runScan(ex device.Executor, pkg string) error {
	if flagProject == "" {
		return emit("scan", nil, nil, &core.Error{Code: "scan.missing_project", Msg: "--project bat buoc", Where: "scan"}, core.ExitUsage)
	}
	proj, dir, err := core.LoadProject(flagProject)
	if err != nil {
		return emit("scan", nil, nil, &core.Error{Code: "scan.project_not_found", Msg: err.Error(), Where: "scan"}, core.ExitUsage)
	}
	serial := flagDevice
	if serial == "" {
		serial = proj.Device
	}
	if serial == "" {
		return emit("scan", nil, nil, &core.Error{Code: "scan.missing_device", Msg: "--device bat buoc", Where: "scan"}, core.ExitUsage)
	}

	ctx := context.Background()
	base, splits, err := pmPath(ctx, ex, serial, pkg)
	if err != nil {
		return emit("scan", nil, nil, &core.Error{
			Code: "scan.pm_path_failed", Msg: err.Error(), Where: "scan",
			Hint: "kiem tra pkg da cai tren device (pm path <pkg> tay de doi chung)",
		}, core.ExitDevice)
	}

	tmp, err := os.MkdirTemp(dir, "scan-apk-")
	if err != nil {
		return emit("scan", nil, nil, &core.Error{Code: "scan.tmp_failed", Msg: err.Error(), Where: "scan"}, core.ExitGeneral)
	}
	defer os.RemoveAll(tmp)

	basePath, err := pullApk(ctx, ex, serial, base, tmp)
	if err != nil {
		return emit("scan", nil, nil, &core.Error{Code: "scan.pull_failed", Msg: err.Error(), Where: "scan"}, core.ExitDevice)
	}
	splitPaths := []string{basePath}
	for _, s := range splits {
		p, err := pullApk(ctx, ex, serial, s, tmp)
		if err != nil {
			return emit("scan", nil, nil, &core.Error{Code: "scan.pull_failed", Msg: err.Error(), Where: "scan"}, core.ExitDevice)
		}
		splitPaths = append(splitPaths, p)
	}

	result, err := scan.Run(scan.ApkSet{BasePath: basePath, SplitPaths: splitPaths})
	if err != nil {
		return emit("scan", nil, nil, &core.Error{Code: "scan.parse_failed", Msg: err.Error(), Where: "scan"}, core.ExitGeneral)
	}
	if len(result.Findings) > 0 {
		if err := core.AppendFindings(dir, result.Findings); err != nil {
			return emit("scan", nil, nil, &core.Error{Code: "scan.findings_save_failed", Msg: err.Error(), Where: "scan"}, core.ExitGeneral)
		}
	}

	code := core.ExitOK
	if result.Framework.Coverage == "unsupported" {
		code = core.ExitUnsupport
	}
	if flagJSON {
		env := core.NewEnvelope("scan", nil, result)
		if code == core.ExitUnsupport {
			env.AddWarning("scan.framework_unsupported", "framework "+result.Framework.Kind+" chua ho tro o v0.1 (chi Java/OkHttp)")
		}
		printJSON(env)
	} else {
		printScanHuman(result)
	}
	return exit(code)
}

func printScanHuman(r scan.Result) {
	fmt.Printf("▶ apk sha256=%s size=%d splits=%v\n", r.Apk.SHA256, r.Apk.Size, r.Apk.Splits)
	fmt.Printf("▶ manifest pkg=%s debuggable=%v cleartext=%v\n", r.Manifest.Package, r.Manifest.Debuggable, r.Manifest.Cleartext)
	if len(r.Manifest.Exported) > 0 {
		fmt.Printf("  exported: %v\n", r.Manifest.Exported)
	}
	if r.Manifest.NetworkSecurityConfig != nil {
		fmt.Printf("  network_security_config: trust_user_anchors=%v cleartext_per_domain=%v\n",
			r.Manifest.NetworkSecurityConfig.TrustUserAnchors, r.Manifest.NetworkSecurityConfig.CleartextPerDomain)
	}
	fmt.Printf("▶ framework kind=%s coverage=%s\n", r.Framework.Kind, r.Framework.Coverage)
	fmt.Printf("▶ endpoints: %v\n", r.Endpoints)
	rasp := "none"
	if r.Hardening.RASP != nil {
		rasp = *r.Hardening.RASP
	}
	fmt.Printf("▶ hardening rasp=%s play_integrity=%q\n", rasp, r.Hardening.PlayIntegrity)
}
