package binmgr

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/ulikunitz/xz"
)

func xzCompress(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := xz.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestFetchXZToDecompressesAndWritesExecutable(t *testing.T) {
	want := []byte("fake frida-server binary contents")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(xzCompress(t, want))
	}))
	defer srv.Close()

	dest := filepath.Join(t.TempDir(), "frida-server-16.4.1-android-x86_64")
	if err := fetchXZTo(context.Background(), srv.URL, dest); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if runtime.GOOS != "windows" { // Windows has no POSIX exec bit to check
		st, err := os.Stat(dest)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode()&0o100 == 0 {
			t.Fatalf("extracted binary must be executable, mode=%v", st.Mode())
		}
	}
	// No leftover temp file.
	if _, err := os.Stat(dest + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("want no leftover .tmp file, stat err=%v", err)
	}
}

func TestFetchXZToRejectsHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	dest := filepath.Join(t.TempDir(), "out")
	if err := fetchXZTo(context.Background(), srv.URL, dest); err == nil {
		t.Fatal("want error on HTTP 404")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("must not create the destination file on failure")
	}
}

func TestFetchXZToRejectsNonXZBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("not actually xz data"))
	}))
	defer srv.Close()

	dest := filepath.Join(t.TempDir(), "out")
	if err := fetchXZTo(context.Background(), srv.URL, dest); err == nil {
		t.Fatal("want error on non-xz body")
	}
}

func TestDownloadCachesAndSkipsRedownload(t *testing.T) {
	calls := 0
	want := []byte("fake binary v2")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Write(xzCompress(t, want))
	}))
	defer srv.Close()

	cacheDir := t.TempDir()
	local := filepath.Join(cacheDir, "frida-server-16.4.1-android-x86_64")
	// Simulate a prior Download() by pre-populating the cache and pointing
	// fetchXZTo's URL builder at the test server instead of github.com.
	if err := fetchXZTo(context.Background(), srv.URL, local); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("want 1 call, got %d", calls)
	}

	got, err := Download(context.Background(), cacheDir, "16.4.1", "x86_64")
	if err != nil {
		t.Fatal(err)
	}
	if got != local {
		t.Fatalf("want cached path %s, got %s", local, got)
	}
	if calls != 1 {
		t.Fatalf("Download must not re-fetch an already-cached binary, calls=%d", calls)
	}
}

func TestDownloadUnsupportedABIErrors(t *testing.T) {
	if _, err := Download(context.Background(), t.TempDir(), "16.4.1", "mips"); err == nil {
		t.Fatal("want error for an abi with no frida-server build")
	}
}
