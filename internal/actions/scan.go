package actions

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
	"github.com/glory/mask/internal/scan"
)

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

// Scan pulls pkg's APK (base + splits) off serial and runs the static
// triage (manifest/endpoint/framework/RASP/integrity), saving any findings.
// Read-only and never gated (capability device.read, CONTRACTS §5) — routed
// through gate.Execute anyway, only so it gets the same scope check every
// other app-scoped action gets (Gate.Execute's scopeDenied runs regardless
// of gated status); scan previously ran outside the Gate entirely and so
// skipped that check even in enforced mode.
func Scan(ctx context.Context, ex device.Executor, gate *core.Gate, actor core.Actor, dir, serial, pkg string) (*core.Envelope, int) {
	var result scan.Result
	var failCode, failHint string
	failExit := core.ExitGeneral

	runErr := gate.Execute(ctx, core.GatedAction{
		Actor: actor, Capabilities: []string{"device.read"}, Target: "app:" + pkg,
		Title: "scan " + pkg, Argv: []string{"adb", "-s", serial, "shell", "pm", "path", pkg},
		Run: func() error {
			base, splits, err := pmPath(ctx, ex, serial, pkg)
			if err != nil {
				failCode, failExit = "scan.pm_path_failed", core.ExitDevice
				failHint = "kiem tra pkg da cai tren device (pm path <pkg> tay de doi chung)"
				return err
			}

			tmp, err := os.MkdirTemp(dir, "scan-apk-")
			if err != nil {
				failCode = "scan.tmp_failed"
				return err
			}
			defer os.RemoveAll(tmp)

			basePath, err := pullApk(ctx, ex, serial, base, tmp)
			if err != nil {
				failCode, failExit = "scan.pull_failed", core.ExitDevice
				return err
			}
			splitPaths := []string{basePath}
			for _, s := range splits {
				p, err := pullApk(ctx, ex, serial, s, tmp)
				if err != nil {
					failCode, failExit = "scan.pull_failed", core.ExitDevice
					return err
				}
				splitPaths = append(splitPaths, p)
			}

			r, err := scan.Run(scan.ApkSet{BasePath: basePath, SplitPaths: splitPaths})
			if err != nil {
				failCode = "scan.parse_failed"
				return err
			}
			if len(r.Findings) > 0 {
				if err := core.AppendFindings(dir, r.Findings); err != nil {
					failCode = "scan.findings_save_failed"
					return err
				}
			}
			result = r
			return nil
		},
	})

	if runErr != nil {
		if runErr == core.ErrDenied && failCode == "" {
			return failEnvelope("scan", &core.Error{Code: "scan.scope_denied", Msg: runErr.Error(), Where: "scan"}, core.ExitDenied)
		}
		return failEnvelope("scan", &core.Error{Code: failCode, Msg: runErr.Error(), Where: "scan", Hint: failHint}, failExit)
	}

	code := core.ExitOK
	if result.Framework.Coverage == "unsupported" {
		code = core.ExitUnsupport
	}
	env := core.NewEnvelope("scan", nil, result)
	if code == core.ExitUnsupport {
		env.AddWarning("scan.framework_unsupported", "framework "+result.Framework.Kind+" chua ho tro o v0.1 (chi Java/OkHttp)")
	}
	return env, code
}
