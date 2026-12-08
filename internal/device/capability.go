package device

import (
	"context"
	"strconv"
	"strings"
	"time"
)

// Confidence grades one Signal (CONTRACTS §4). A probe never fails as a whole
// because one signal is ambiguous — it just degrades to "unknown".
type Confidence string

const (
	ConfidenceHigh    Confidence = "high"
	ConfidenceMedium  Confidence = "medium"
	ConfidenceLow     Confidence = "low"
	ConfidenceUnknown Confidence = "unknown"
)

// Signal is one probed value with its own confidence and source (CONTRACTS §4).
type Signal struct {
	Value      any        `json:"value"`
	Confidence Confidence `json:"confidence"`
	Source     string     `json:"source"`
}

func unknownSignal() Signal { return Signal{Value: nil, Confidence: ConfidenceUnknown} }

// Capability is DeviceCapability (CONTRACTS §4) — mode engine filters on
// confidence >= medium; "unknown" is asked about or overridden, never auto-excluded.
type Capability struct {
	Serial      string         `json:"serial"`
	Fingerprint string         `json:"fingerprint"`
	Kind        string         `json:"kind"` // "real" | "emulator"
	ABI         Signal         `json:"abi"`
	AndroidAPI  Signal         `json:"android_api"`
	PageSize    Signal         `json:"page_size_kb"`
	MTE         Signal         `json:"mte"`
	Root        Signal         `json:"root"`
	RootVersion Signal         `json:"root_version"`
	Zygisk      Signal         `json:"zygisk"`
	Denylist    Signal         `json:"denylist"`
	SuToShell   Signal         `json:"su_to_shell"`
	Overrides   map[string]any `json:"overrides,omitempty"`
	ProbedAt    string         `json:"probed_at"`
}

func getprop(ctx context.Context, ex Executor, serial, prop string) (string, error) {
	out, _, err := ex.Exec(ctx, []string{"adb", "-s", serial, "shell", "getprop", prop})
	return strings.TrimSpace(out), err
}

func shell(ctx context.Context, ex Executor, serial string, args ...string) (string, error) {
	argv := append([]string{"adb", "-s", serial, "shell"}, args...)
	out, _, err := ex.Exec(ctx, argv)
	return strings.TrimSpace(out), err
}

// ListSerials runs `adb devices` and returns serials in the ready "device"
// state (skips "offline"/"unauthorized").
func ListSerials(ctx context.Context, ex Executor) ([]string, error) {
	out, _, err := ex.Exec(ctx, []string{"adb", "devices"})
	if err != nil {
		return nil, err
	}
	var serials []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "List of devices") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == "device" {
			serials = append(serials, fields[0])
		}
	}
	return serials, nil
}

// Probe builds a Capability via a fixed sequence of read-only probes
// (capability "device.read" — never gated, CONTRACTS §5). Each signal
// degrades independently; nothing here can abort the whole probe.
func Probe(ctx context.Context, ex Executor, serial string) Capability {
	c := Capability{Serial: serial, ProbedAt: time.Now().UTC().Format(time.RFC3339)}

	if fp, err := getprop(ctx, ex, serial, "ro.build.fingerprint"); err == nil && fp != "" {
		c.Fingerprint = fp
	}
	c.ABI = probeABI(ctx, ex, serial)
	c.AndroidAPI = probeAndroidAPI(ctx, ex, serial)
	c.Kind = probeKind(ctx, ex, serial)
	c.PageSize = probePageSize(ctx, ex, serial)
	c.MTE = probeMTE(ctx, ex, serial)
	c.Root, c.RootVersion = probeRoot(ctx, ex, serial)
	c.Zygisk = probeZygisk(ctx, ex, serial, c.Root)
	c.Denylist = probeDenylist(ctx, ex, serial, c.Root)
	c.SuToShell = probeSuToShell(ctx, ex, serial)
	return c
}

func probeABI(ctx context.Context, ex Executor, serial string) Signal {
	v, err := getprop(ctx, ex, serial, "ro.product.cpu.abi")
	if err != nil || v == "" {
		return unknownSignal()
	}
	return Signal{Value: v, Confidence: ConfidenceHigh, Source: "getprop ro.product.cpu.abi"}
}

func probeAndroidAPI(ctx context.Context, ex Executor, serial string) Signal {
	v, err := getprop(ctx, ex, serial, "ro.build.version.sdk")
	if err != nil || v == "" {
		return unknownSignal()
	}
	n, convErr := strconv.Atoi(v)
	if convErr != nil {
		return unknownSignal()
	}
	return Signal{Value: n, Confidence: ConfidenceHigh, Source: "getprop ro.build.version.sdk"}
}

// probeKind is a heuristic (qemu prop / hardware name) — good enough to
// prioritize emulator x86_64 in v0.1, not meant as a security boundary.
func probeKind(ctx context.Context, ex Executor, serial string) string {
	qemu, _ := getprop(ctx, ex, serial, "ro.kernel.qemu")
	hw, _ := getprop(ctx, ex, serial, "ro.hardware")
	hw = strings.ToLower(hw)
	if qemu == "1" || strings.Contains(hw, "goldfish") || strings.Contains(hw, "ranchu") {
		return "emulator"
	}
	return "real"
}

func probePageSize(ctx context.Context, ex Executor, serial string) Signal {
	out, err := shell(ctx, ex, serial, "getconf", "PAGE_SIZE")
	if err != nil || out == "" {
		return unknownSignal()
	}
	bytesz, convErr := strconv.Atoi(out)
	if convErr != nil {
		return unknownSignal()
	}
	return Signal{Value: bytesz / 1024, Confidence: ConfidenceHigh, Source: "getconf PAGE_SIZE"}
}

// probeMTE is low-confidence by design (CONTRACTS §4 review Phần 1c) — most
// devices simply won't report this prop; absence is "unknown", not "off".
func probeMTE(ctx context.Context, ex Executor, serial string) Signal {
	out, err := getprop(ctx, ex, serial, "ro.arm64.memtag.bootctl")
	if err != nil || out == "" {
		return unknownSignal()
	}
	on := !strings.EqualFold(out, "none") && out != "0"
	return Signal{Value: on, Confidence: ConfidenceLow, Source: "getprop ro.arm64.memtag.bootctl"}
}

// probeRoot covers all three parallel root systems (Magisk, KernelSU, APatch)
// per CONTRACTS §4 review 1b — never assumes Magisk.
func probeRoot(ctx context.Context, ex Executor, serial string) (root, version Signal) {
	if out, err := shell(ctx, ex, serial, "su", "-c", "magisk -v"); err == nil && out != "" {
		return Signal{Value: "magisk", Confidence: ConfidenceHigh, Source: "su -c magisk -v"},
			Signal{Value: out, Confidence: ConfidenceHigh, Source: "su -c magisk -v"}
	}
	if present(ctx, ex, serial, "/data/adb/ksu") {
		return Signal{Value: "kernelsu", Confidence: ConfidenceMedium, Source: "ls /data/adb/ksu"}, unknownSignal()
	}
	if present(ctx, ex, serial, "/data/adb/ap") {
		return Signal{Value: "apatch", Confidence: ConfidenceMedium, Source: "ls /data/adb/ap"}, unknownSignal()
	}
	return Signal{Value: "none", Confidence: ConfidenceLow}, unknownSignal()
}

func present(ctx context.Context, ex Executor, serial, path string) bool {
	out, err := shell(ctx, ex, serial, "ls", path)
	return err == nil && out != "" && !strings.Contains(out, "No such file")
}

// probeZygisk/probeDenylist are Magisk-specific (CONTRACTS §4 review 1b:
// KernelSU uses ZygiskNext instead) — unknown on any other root or on error.
func probeZygisk(ctx context.Context, ex Executor, serial string, root Signal) Signal {
	if root.Value != "magisk" {
		return unknownSignal()
	}
	out, err := shell(ctx, ex, serial, "su", "-c", `magisk --sqlite "select value from settings where key='zygisk'"`)
	if err != nil || out == "" {
		return unknownSignal()
	}
	val := "off"
	if strings.Contains(out, "value=1") {
		val = "on"
	}
	return Signal{Value: val, Confidence: ConfidenceMedium, Source: "magisk --sqlite zygisk"}
}

func probeDenylist(ctx context.Context, ex Executor, serial string, root Signal) Signal {
	if root.Value != "magisk" {
		return unknownSignal()
	}
	out, err := shell(ctx, ex, serial, "su", "-c", `magisk --sqlite "select value from settings where key='denylist'"`)
	if err != nil || out == "" {
		return unknownSignal()
	}
	val := "off"
	if strings.Contains(out, "value=1") {
		val = "enforce"
	}
	return Signal{Value: val, Confidence: ConfidenceMedium, Source: "magisk --sqlite denylist"}
}

func probeSuToShell(ctx context.Context, ex Executor, serial string) Signal {
	out, err := shell(ctx, ex, serial, "su", "-c", "id")
	if err != nil || out == "" {
		return Signal{Value: false, Confidence: ConfidenceMedium, Source: "su -c id"}
	}
	return Signal{Value: strings.Contains(out, "uid=0"), Confidence: ConfidenceHigh, Source: "su -c id"}
}
