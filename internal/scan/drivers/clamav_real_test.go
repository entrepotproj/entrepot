package drivers_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/entrepotproj/entrepot/internal/scan/drivers"
)

// TestClamAVReal runs the driver against a real clamav-rest service and
// clamd (CI starts ajilaag/clamav-rest with MAX_FILE_SIZE=1M):
//
//	CLAMAV_REST_URL=http://localhost:9000 CLAMAV_REST_MAX_FILE_SIZE=1048576 \
//	  go test -run ClamAVReal -v ./internal/scan/drivers/
func TestClamAVReal(t *testing.T) {
	url := os.Getenv("CLAMAV_REST_URL")
	if url == "" {
		t.Skip("set CLAMAV_REST_URL to a clamav-rest service")
	}
	drivers.ResetClamAVCache()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	c := &drivers.ClamAV{URL: url}

	h, err := c.Check(ctx)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	t.Logf("%s, signatures %s, %s", h.Version, h.Signatures, h.Age())
	// The signature date clamd reports is readable (maxSignatureAgeHours).
	// clamd writes it in its time zone (CI runs it in UTC, as the chart
	// does); allow for one ahead of UTC.
	if age := time.Since(h.SignatureTime); h.SignatureTime.IsZero() || age < -3*time.Hour || age > 2*365*24*time.Hour {
		t.Fatalf("signature date not read correctly from %q: %v", h.Signatures, h.SignatureTime)
	}

	// Image layers as stored: gzip-compressed tars. clamd unpacks them.
	eicar := strings.Join([]string{`X5O!P%@AP[4\PZX54(P^)7CC)7}$`, "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!", "$H+H*"}, "")
	clean := realLayer(t, map[string]string{"etc/os-release": "NAME=Test\n", "usr/bin/tool": "#!/bin/sh\necho hi\n"})
	infected := realLayer(t, map[string]string{"usr/share/doc/readme": "docs\n", "opt/app/eicar.com": eicar})
	o, err := c.Scan(ctx, drivers.Target{Kind: drivers.KindFiles, Files: []drivers.File{
		clamFile("sha256:clean.tar.gz", "layer clean", clean),
		clamFile("sha256:infected.tar.gz", "layer infected", infected),
	}})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	t.Logf("files: %+v findings: %+v", o.Files, o.Findings)
	if o.Files[0].Result != "OK" || len(o.Findings) != 1 || o.Findings[0].Package != "layer infected" ||
		!strings.HasPrefix(o.Findings[0].VulnID, drivers.ThreatMalware) || !strings.Contains(strings.ToLower(o.Findings[0].VulnID), "eicar") {
		t.Fatalf("unexpected verdicts")
	}
	if !strings.HasPrefix(o.ScannerVersion, "ClamAV ") || o.DBVersion == "" {
		t.Fatalf("versions: %q %q", o.ScannerVersion, o.DBVersion)
	}

	// Larger than the service's MAX_FILE_SIZE: refused, as an error.
	if max, _ := strconv.Atoi(os.Getenv("CLAMAV_REST_MAX_FILE_SIZE")); max > 0 {
		big := make([]byte, 4*max)
		_, _ = rand.Read(big)
		_, err := c.Scan(ctx, drivers.Target{Kind: drivers.KindFiles, Files: []drivers.File{clamFile("big.bin", "", big)}})
		if err == nil || !strings.Contains(err.Error(), "MAX_FILE_SIZE") {
			t.Fatalf("oversized file: %v", err)
		}
		t.Logf("oversized file: %v", err)
	}
}

func realLayer(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(content))
	}
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

// TestClamAVRealLimits checks, against a real service started with the Helm
// chart's clamd options (AlertExceedsMax) and a small MAX_FILES, that an
// archive with more files is reported as a BLOCKED finding instead of
// clean:
//
//	CLAMAV_REST_URL=http://localhost:9000 CLAMAV_REST_MAX_FILES=5 \
//	  go test -run ClamAVRealLimits -v ./internal/scan/drivers/
func TestClamAVRealLimits(t *testing.T) {
	url := os.Getenv("CLAMAV_REST_URL")
	maxFiles, _ := strconv.Atoi(os.Getenv("CLAMAV_REST_MAX_FILES"))
	if url == "" || maxFiles <= 0 {
		t.Skip("set CLAMAV_REST_URL and CLAMAV_REST_MAX_FILES (a service with AlertExceedsMax)")
	}
	drivers.ResetClamAVCache()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	c := &drivers.ClamAV{URL: url}
	files := map[string]string{}
	for i := range 4 * maxFiles {
		files["usr/share/doc/f"+strconv.Itoa(i)] = "file " + strconv.Itoa(i) + "\n"
	}
	o, err := c.Scan(ctx, drivers.Target{Kind: drivers.KindFiles, Files: []drivers.File{
		clamFile("sha256:many.tar.gz", "layer many", realLayer(t, files)),
	}})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	t.Logf("files: %+v findings: %+v", o.Files, o.Findings)
	if len(o.Findings) != 1 || !strings.HasPrefix(o.Findings[0].VulnID, drivers.ThreatBlocked+"Heuristics.Limits.Exceeded") {
		t.Fatalf("an archive over MAX_FILES was not reported as exceeding a limit")
	}
}
