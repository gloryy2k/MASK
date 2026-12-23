package scan

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/glory/mask/internal/axml"
)

// ApkInfo is the "apk" sub-object of `mask scan`'s data (CONTRACTS §9).
type ApkInfo struct {
	SHA256 string   `json:"sha256"`
	Size   int64    `json:"size"`
	Splits []string `json:"splits"`
}

// ApkSet is every split of one installed package, already pulled to local
// disk (CONTRACTS §9: "Phải pm path <pkg> rồi merge mọi split" before
// looking for native libs/framework markers — those live in the ABI split,
// not base.apk alone).
type ApkSet struct {
	BasePath   string
	SplitPaths []string // includes BasePath
}

type manifestData struct {
	manifestXML  []byte
	nativeLibs   []string
	assetPaths   []string
	xmlResources [][]byte
	// dexFiles holds each classes*.dex SEPARATELY — a multidex app's
	// classes2.dex etc. are each their own valid dex file with their own
	// header/offsets; concatenating their raw bytes would not parse as one
	// bigger dex (internal/dex.Strings is called once per entry).
	dexFiles [][]byte
}

// Load reads every split's zip directory: hashes+sizes the apk set, and
// merges native libs/assets/dex/xml-resources across all splits.
func (s ApkSet) Load() (ApkInfo, manifestData, error) {
	var info ApkInfo
	var md manifestData

	for _, p := range s.SplitPaths {
		info.Splits = append(info.Splits, filepath.Base(p))
		fi, err := os.Stat(p)
		if err != nil {
			return info, md, err
		}
		info.Size += fi.Size()

		if err := scanOneSplit(p, p == s.BasePath, &md); err != nil {
			return info, md, err
		}
	}

	if s.BasePath != "" {
		h, err := sha256File(s.BasePath)
		if err != nil {
			return info, md, err
		}
		info.SHA256 = h
	}
	return info, md, nil
}

func scanOneSplit(path string, isBase bool, md *manifestData) error {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer zr.Close()

	for _, f := range zr.File {
		switch {
		case isBase && f.Name == "AndroidManifest.xml":
			b, err := readZipFile(f)
			if err != nil {
				return err
			}
			md.manifestXML = b
		case strings.HasPrefix(f.Name, "lib/") && strings.HasSuffix(f.Name, ".so"):
			md.nativeLibs = append(md.nativeLibs, f.Name)
		case strings.HasPrefix(f.Name, "assets/"):
			md.assetPaths = append(md.assetPaths, f.Name)
		case strings.HasPrefix(f.Name, "res/xml") && strings.HasSuffix(f.Name, ".xml"):
			b, err := readZipFile(f)
			if err != nil {
				return err
			}
			md.xmlResources = append(md.xmlResources, b)
		case strings.HasPrefix(f.Name, "classes") && strings.HasSuffix(f.Name, ".dex"):
			b, err := readZipFile(f)
			if err != nil {
				return err
			}
			md.dexFiles = append(md.dexFiles, b)
		}
	}
	return nil
}

// FindNetworkSecurityConfig scans every res/xml*/*.xml resource for the one
// whose root is <network-security-config>. This sidesteps resolving the
// manifest's android:networkSecurityConfig resource reference, which would
// need parsing resources.arsc too (a separate, bigger binary format) — a
// deliberate scope cut (CLAUDE.md "mỏng, không dep"); fine as long as an APK
// doesn't ship multiple candidate xml resources shaped like an NSC file.
func FindNetworkSecurityConfig(xmlResources [][]byte) (*NSCInfo, bool) {
	for _, data := range xmlResources {
		doc, err := axml.Parse(data)
		if err != nil {
			continue
		}
		root, ok := doc.Root()
		if !ok || root.Name != "network-security-config" {
			continue
		}
		info, err := ParseNetworkSecurityConfig(data)
		if err != nil {
			continue
		}
		return &info, true
	}
	return nil, false
}

func readZipFile(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
