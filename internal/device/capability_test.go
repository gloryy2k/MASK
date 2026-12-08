package device

import (
	"context"
	"strings"
	"testing"

	"github.com/glory/mask/test/fakedevice"
)

func scriptedEmulatorMagisk() *fakedevice.Scripted {
	return &fakedevice.Scripted{Respond: func(argv []string) (string, string, error) {
		line := strings.Join(argv, " ")
		switch {
		case strings.Contains(line, "ro.build.fingerprint"):
			return "google/sdk_gphone64_x86_64/emulator64_x86_64_arm64:15/AP31", "", nil
		case strings.Contains(line, "ro.product.cpu.abi"):
			return "x86_64", "", nil
		case strings.Contains(line, "ro.build.version.sdk"):
			return "35", "", nil
		case strings.Contains(line, "ro.kernel.qemu"):
			return "1", "", nil
		case strings.Contains(line, "ro.hardware"):
			return "ranchu", "", nil
		case strings.Contains(line, "PAGE_SIZE"):
			return "4096", "", nil
		case strings.Contains(line, "ro.arm64.memtag.bootctl"):
			return "", "", nil // not reported -> unknown
		case strings.Contains(line, "magisk -v"):
			return "27.0:MAGISK", "", nil
		case strings.Contains(line, "key='zygisk'"):
			return "value=1", "", nil
		case strings.Contains(line, "key='denylist'"):
			return "value=0", "", nil
		case strings.Contains(line, "su -c id"):
			return "uid=0(root) gid=0(root)", "", nil
		}
		return "", "", nil
	}}
}

func TestProbeEmulatorMagiskHighConfidence(t *testing.T) {
	fake := scriptedEmulatorMagisk()
	c := Probe(context.Background(), fake, "emulator-5554")

	if c.ABI.Value != "x86_64" || c.ABI.Confidence != ConfidenceHigh {
		t.Fatalf("abi: %+v", c.ABI)
	}
	if c.AndroidAPI.Value != 35 || c.AndroidAPI.Confidence != ConfidenceHigh {
		t.Fatalf("android_api: %+v", c.AndroidAPI)
	}
	if c.Kind != "emulator" {
		t.Fatalf("kind: %q", c.Kind)
	}
	if c.PageSize.Value != 4 {
		t.Fatalf("page_size_kb: %+v", c.PageSize)
	}
	if c.Root.Value != "magisk" {
		t.Fatalf("root: %+v", c.Root)
	}
	if c.Zygisk.Value != "on" {
		t.Fatalf("zygisk: %+v", c.Zygisk)
	}
	if c.Denylist.Value != "off" {
		t.Fatalf("denylist: %+v", c.Denylist)
	}
	if c.SuToShell.Value != true {
		t.Fatalf("su_to_shell: %+v", c.SuToShell)
	}
	// An unreported, genuinely ambiguous signal (MTE) must degrade to
	// unknown, not fail the whole probe (CONTRACTS §4).
	if c.MTE.Confidence != ConfidenceUnknown {
		t.Fatalf("mte should be unknown when unreported, got %+v", c.MTE)
	}
}

// TestProbeNoRootDegradesSoftly: a device with no su/root must not error out
// of the probe — every signal just degrades (CONTRACTS §4: "một tín hiệu mơ
// hồ KHÔNG fail cả probe").
func TestProbeNoRootDegradesSoftly(t *testing.T) {
	fake := &fakedevice.Scripted{Respond: func(argv []string) (string, string, error) {
		line := strings.Join(argv, " ")
		if strings.Contains(line, "ro.product.cpu.abi") {
			return "arm64-v8a", "", nil
		}
		// everything else (su, magisk, ls /data/adb/*) fails: no root.
		return "", "permission denied", context.DeadlineExceeded
	}}

	c := Probe(context.Background(), fake, "Pixel7-ab12cd")
	if c.ABI.Value != "arm64-v8a" {
		t.Fatalf("abi should still resolve independently: %+v", c.ABI)
	}
	if c.Root.Value != "none" {
		t.Fatalf("root should degrade to none, got %+v", c.Root)
	}
	if c.SuToShell.Value != false {
		t.Fatalf("su_to_shell should degrade to false, got %+v", c.SuToShell)
	}
	if c.Zygisk.Confidence != ConfidenceUnknown || c.Denylist.Confidence != ConfidenceUnknown {
		t.Fatalf("zygisk/denylist must stay unknown without magisk root: zygisk=%+v denylist=%+v", c.Zygisk, c.Denylist)
	}
}

func TestListSerialsSkipsOfflineAndUnauthorized(t *testing.T) {
	fake := &fakedevice.Fake{Stdout: "List of devices attached\n" +
		"emulator-5554\tdevice\n" +
		"ZY224\toffline\n" +
		"ZY225\tunauthorized\n" +
		"\n"}
	serials, err := ListSerials(context.Background(), fake)
	if err != nil {
		t.Fatal(err)
	}
	if len(serials) != 1 || serials[0] != "emulator-5554" {
		t.Fatalf("want [emulator-5554], got %v", serials)
	}
}
