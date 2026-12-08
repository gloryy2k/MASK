package binmgr

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/ulikunitz/xz"
)

// CacheDir is ~/.mask/cache/frida-server — where Download keeps extracted
// binaries so a repeat `mask setup` for the same (version, abi) is instant
// and offline.
func CacheDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".mask", "cache", "frida-server"), nil
}

// releaseURL is frida's own GitHub release asset — the "official" source
// CLAUDE.md's "KHÔNG auto-fetch Codeshare lúc runtime" rule doesn't cover:
// that rule is about community-maintained unpin *scripts* (vendor-and-pin
// those instead), not the frida-server binary itself, which has no
// vendorable source form and is already what `doctor`/`frida` trust on PATH.
func releaseURL(version, asset string) string {
	return fmt.Sprintf("https://github.com/frida/frida/releases/download/%s/%s", version, asset)
}

// Download fetches and decompresses frida-server for (version, abi),
// caching the extracted binary at CacheDir()/frida-server-<version>-<abi> —
// a second call for the same pair returns the cached path without touching
// the network. Returns the local path to the extracted (executable) binary.
func Download(ctx context.Context, cacheDir, version, abi string) (string, error) {
	asset, err := AssetName(version, abi)
	if err != nil {
		return "", err
	}
	local := filepath.Join(cacheDir, strings.TrimSuffix(asset, ".xz"))
	if st, err := os.Stat(local); err == nil && st.Size() > 0 {
		return local, nil
	}

	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return "", fmt.Errorf("binmgr: create cache dir: %w", err)
	}
	if err := fetchXZTo(ctx, releaseURL(version, asset), local); err != nil {
		return "", err
	}
	return local, nil
}

// fetchXZTo downloads an .xz stream from url, decompresses it, and writes
// the result to dest (atomically — via a temp file renamed into place).
// Split out from Download so it's testable against an httptest.Server
// instead of the real github.com.
func fetchXZTo(ctx context.Context, url, dest string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("binmgr: build request for %s: %w", url, err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("binmgr: download %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("binmgr: download %s: HTTP %d (version/abi khong co build nay?)", url, resp.StatusCode)
	}

	xr, err := xz.NewReader(resp.Body)
	if err != nil {
		return fmt.Errorf("binmgr: %s khong phai xz hop le: %w", url, err)
	}

	tmp := dest + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return fmt.Errorf("binmgr: create %s: %w", tmp, err)
	}
	if _, err := io.Copy(f, xr); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("binmgr: extract %s: %w", url, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("binmgr: finalize %s: %w", dest, err)
	}
	return nil
}
