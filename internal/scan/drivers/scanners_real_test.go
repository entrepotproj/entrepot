package drivers_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/entrepotproj/entrepot/internal/scan/drivers"
)

// TestGrypeReal and TestTrivyReal run the drivers against real scanner
// binaries, which download their vulnerability databases. CI takes the
// binaries from the Dockerfile's tools stage, so the versions the scanner
// image pins are the ones tested:
//
//	GRYPE_BINARY=/path/to/grype TRIVY_BINARY=/path/to/trivy \
//	  go test -run 'GrypeReal|TrivyReal' -v ./internal/scan/drivers/
//
// They scan a package SBOM (lodash 4.17.20, CVE-2021-23337), an OS package
// SBOM with a distro (Debian 11 openssl 1.1.1n, fixed in later Debian
// security updates) and an OCI image layout containing that lodash, which
// are the three shapes of target the worker hands the drivers.
func TestGrypeReal(t *testing.T) {
	bin := os.Getenv("GRYPE_BINARY")
	if bin == "" {
		t.Skip("set GRYPE_BINARY to a grype binary")
	}
	g := &drivers.Grype{Binary: bin, WorkDir: t.TempDir()}
	testRealScanner(t, g)
}

func TestTrivyReal(t *testing.T) {
	bin := os.Getenv("TRIVY_BINARY")
	if bin == "" {
		t.Skip("set TRIVY_BINARY to a trivy binary")
	}
	// TRIVY_DB_REPOSITORY (for example ghcr.io/aquasecurity/trivy-db)
	// overrides the default mirror where that is unreachable.
	var extra []string
	if r := os.Getenv("TRIVY_DB_REPOSITORY"); r != "" {
		extra = []string{"--db-repository", r}
	}
	tr := &drivers.Trivy{Binary: bin, WorkDir: t.TempDir(), ExtraArgs: append(extra, "--cache-dir", t.TempDir())}
	testRealScanner(t, tr)
}

type realScanner interface {
	Scan(context.Context, drivers.Target) (*drivers.Outcome, error)
	Version(context.Context) (string, string, error)
}

func testRealScanner(t *testing.T, d realScanner) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	v, _, err := d.Version(ctx)
	if err != nil || v == "" || strings.ContainsAny(v, " \n") {
		t.Fatalf("version: %q, %v", v, err)
	}
	t.Logf("version %s", v)

	dir := t.TempDir()
	scan := func(name string, tg drivers.Target) *drivers.Outcome {
		t.Helper()
		o, err := d.Scan(ctx, tg)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if o.Status != drivers.StatusOK || o.ScannerVersion == "" || o.DBVersion == "" {
			t.Fatalf("%s: status %q, scanner version %q, DB version %q", name, o.Status, o.ScannerVersion, o.DBVersion)
		}
		t.Logf("%s: %d findings, scanner %s, DB %s", name, len(o.Findings), o.ScannerVersion, o.DBVersion)
		return o
	}
	lodash := func(name string, o *drivers.Outcome) {
		t.Helper()
		if !slices.ContainsFunc(o.Findings, func(f drivers.Finding) bool {
			return f.Package == "lodash" && f.InstalledVersion == "4.17.20" && f.Severity != "" &&
				(f.VulnID == "CVE-2021-23337" || f.VulnID == "GHSA-35jh-r3h4-6jhm")
		}) {
			t.Fatalf("%s: CVE-2021-23337 in lodash 4.17.20 not found in %+v", name, o.Findings)
		}
	}

	npm := filepath.Join(dir, "npm.cdx.json")
	if err := drivers.WriteSBOM(npm, drivers.Package{Type: "npm", Name: "lodash", Version: "4.17.20"}, ""); err != nil {
		t.Fatal(err)
	}
	lodash("npm SBOM", scan("npm SBOM", drivers.Target{Kind: drivers.KindPackage, SBOMPath: npm}))

	deb := filepath.Join(dir, "deb.cdx.json")
	if err := drivers.WriteSBOM(deb, drivers.Package{Type: "deb", Namespace: "debian", Name: "openssl",
		Version: "1.1.1n-0+deb11u3", Qualifiers: map[string]string{"arch": "amd64", "distro": "debian-11"}}, "debian-11"); err != nil {
		t.Fatal(err)
	}
	o := scan("deb SBOM", drivers.Target{Kind: drivers.KindPackage, SBOMPath: deb, Distro: "debian-11"})
	if !slices.ContainsFunc(o.Findings, func(f drivers.Finding) bool {
		return f.Package == "openssl" && strings.HasPrefix(f.VulnID, "CVE-") && f.FixedVersion != ""
	}) {
		t.Fatalf("deb SBOM: no fixed openssl CVE for Debian 11 in %+v", o.Findings)
	}

	layout := filepath.Join(dir, "layout")
	writeOCILayout(t, layout, map[string]string{
		"app/node_modules/lodash/package.json": `{"name": "lodash", "version": "4.17.20", "license": "MIT"}`,
		"app/package.json":                     `{"name": "app", "version": "1.0.0", "dependencies": {"lodash": "4.17.20"}}`,
	})
	lodash("image", scan("image", drivers.Target{Kind: drivers.KindImage, LayoutDir: layout, Description: "test image"}))
}

// writeOCILayout writes a one-layer linux/amd64 image as an OCI image
// layout, the shape the worker exports Docker images in.
func writeOCILayout(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	blobs := filepath.Join(dir, "blobs", "sha256")
	if err := os.MkdirAll(blobs, 0o755); err != nil {
		t.Fatal(err)
	}
	put := func(b []byte) (string, int) {
		sum := sha256.Sum256(b)
		h := hex.EncodeToString(sum[:])
		if err := os.WriteFile(filepath.Join(blobs, h), b, 0o644); err != nil {
			t.Fatal(err)
		}
		return "sha256:" + h, len(b)
	}
	js := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	layer := realLayer(t, files) // gzip-compressed tar
	diffSum := sha256.Sum256(gunzip(t, layer))
	layerDigest, layerSize := put(layer)
	cfgDigest, cfgSize := put(js(map[string]any{
		"architecture": "amd64", "os": "linux",
		"config": map[string]any{},
		"rootfs": map[string]any{"type": "layers", "diff_ids": []string{"sha256:" + hex.EncodeToString(diffSum[:])}},
	}))
	manDigest, manSize := put(js(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfgDigest, "size": cfgSize},
		"layers": []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerDigest, "size": layerSize}},
	}))
	index := js(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
		"manifests": []any{map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": manDigest, "size": manSize,
			"platform": map[string]any{"architecture": "amd64", "os": "linux"}}},
	})
	if err := os.WriteFile(filepath.Join(dir, "index.json"), index, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
}

func gunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
