package scan_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/entrepotproj/entrepot/internal/config"
	"github.com/entrepotproj/entrepot/internal/scan/drivers"
	"github.com/entrepotproj/entrepot/internal/scan/drivers/clamfake"
	"github.com/entrepotproj/entrepot/internal/testutil"
)

// newClamInst starts an instance with a ClamAV scanner "clam" backed by a
// fake clamav-rest service.
func newClamInst(t *testing.T, opts ...testutil.Option) (*testutil.Instance, *clamfake.Server) {
	t.Helper()
	drivers.ResetClamAVCache()
	srv := clamfake.New()
	t.Cleanup(srv.Close)
	inst := newInst(t, opts...)
	inst.JSON("POST", "/scanners", map[string]any{"name": "clam", "type": "clamav",
		"clamav": map[string]any{"url": srv.URL, "timeoutSeconds": 20}}, http.StatusCreated, nil)
	return inst, srv
}

// gzipLayer is a gzip-compressed tar layer with one file, like a real
// image layer.
func gzipLayer(t *testing.T, name, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write([]byte(content))
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

// Every layer of an image is sent to ClamAV on its own; a layer shared by
// images is sent once (same content, same signatures); an infected layer
// blocks the image and is named in the message.
func TestClamAVDockerLayers(t *testing.T) {
	inst, srv := newClamInst(t)
	inst.CreateRepo("docker-clam", "docker", "hosted", scanSettings([]string{"clam"}, "quarantine", map[string]any{"blockUntilScanned": true}))
	startWorkers(t, inst)

	base := "base layer shared by every image"
	app := layerImage(t, base, "app layer v1")
	if err := remote.Write(imageRef(t, inst, "docker-clam/team/app:v1"), app, adminAuth); err != nil {
		t.Fatalf("push: %v", err)
	}
	c := findComponent(t, inst, "docker-clam", "team/app", "v1")
	waitState(t, inst, c.ID, "clean")
	if n := len(srv.Scans()); n != 2 {
		t.Fatalf("scans after app: %d", n)
	}
	res := mdResults(t, inst, c.ID).Results
	if files := res[0].Files; len(files) != 2 || files[0].Name != "layer "+layerDigest(t, app, 0)[:19] || files[0].Result != "OK" {
		t.Fatalf("files: %+v", files)
	}
	if sm := summaryOf(t, inst, c.ID); sm["scannerVersion"] != "ClamAV 1.4.3" || !strings.HasPrefix(sm["dbVersion"].(string), "27510") {
		t.Fatalf("summary: %v", sm)
	}

	other := layerImage(t, base, "other layer")
	if err := remote.Write(imageRef(t, inst, "docker-clam/team/other:v1"), other, adminAuth); err != nil {
		t.Fatal(err)
	}
	co := findComponent(t, inst, "docker-clam", "team/other", "v1")
	waitState(t, inst, co.ID, "clean")
	if n := len(srv.Scans()); n != 3 {
		t.Fatalf("shared base layer sent again: %d scans", n)
	}
	if f := mdResults(t, inst, co.ID).Results[0].Files; !f[0].Cached || f[1].Cached {
		t.Fatalf("files: %+v", f)
	}

	evil := layerImage(t, base, "dropper X-CLAMFAKE-MALWARE")
	if err := remote.Write(imageRef(t, inst, "docker-clam/team/evil:v1"), evil, adminAuth); err != nil {
		t.Fatal(err)
	}
	ce := findComponent(t, inst, "docker-clam", "team/evil", "v1")
	waitState(t, inst, ce.ID, "vulnerable")
	short := strings.TrimPrefix(layerDigest(t, evil, 1), "sha256:")[:12]
	b := testutil.Expect(t, inst.Do("GET", "/v2/docker-clam/team/evil/manifests/v1", testutil.BootstrapToken, nil), http.StatusForbidden)
	if !strings.Contains(b, "MALWARE:Win.Test.EICAR_HDB-1 detected by clam in layer sha256:"+short+" (team/evil:v1)") {
		t.Fatalf("blocked: %s", b)
	}
	f := mdResults(t, inst, ce.ID).Results[0]
	if len(f.Findings) != 1 || f.Findings[0].Kind != "malware" || f.Findings[0].Severity != "critical" ||
		f.Files[1].Result != "Win.Test.EICAR_HDB-1" {
		t.Fatalf("results: %+v", f)
	}

	// A real (gzip-compressed tar) layer is sent as stored; ClamAV unpacks
	// it.
	gz, err := mutate.AppendLayers(empty.Image,
		static.NewLayer(gzipLayer(t, "usr/bin/tool", "payload X-CLAMFAKE-MALWARE"), types.OCILayer))
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(imageRef(t, inst, "docker-clam/team/gz:v1"), gz, adminAuth); err != nil {
		t.Fatal(err)
	}
	cg := findComponent(t, inst, "docker-clam", "team/gz", "v1")
	waitState(t, inst, cg.ID, "vulnerable")
}

// Package files are scanned before they can be downloaded: a clean wheel
// is held, then served; an infected one is blocked with the signature.
func TestClamAVScansUploads(t *testing.T) {
	inst, _ := newClamInst(t)
	inst.CreateRepo("py-clam", "pypi", "hosted", scanSettings([]string{"clam"}, "quarantine",
		map[string]any{"blockUntilScanned": true, "holdSeconds": 30}))
	startWorkers(t, inst)

	good, goodName := markedWheel(t, "good", "1.0", "")
	testutil.Expect(t, uploadFile(t, inst, "py-clam", goodName, good), http.StatusCreated)
	r := await(t, getAsync(inst, "/repository/py-clam/packages/good/1.0/"+goodName))
	if r.code != http.StatusOK || r.body != string(good) {
		t.Fatalf("clean wheel: %d %s", r.code, r.body)
	}

	evil, evilName := markedWheel(t, "evil", "1.0", "X-CLAMFAKE-PUA")
	testutil.Expect(t, uploadFile(t, inst, "py-clam", evilName, evil), http.StatusCreated)
	r = await(t, getAsync(inst, "/repository/py-clam/packages/evil/1.0/"+evilName))
	want := "PUA:PUA.Win.Packer.Generic detected by clam in packages/evil/1.0/" + evilName + " (evil@1.0)"
	if r.code != http.StatusForbidden || !strings.Contains(r.body, want) {
		t.Fatalf("infected wheel: %d %s", r.code, r.body)
	}
}

// ClamAV being unreachable fails closed with blockOnError: downloads are
// blocked until a retry succeeds.
func TestClamAVFailClosed(t *testing.T) {
	inst, srv := newClamInst(t, func(c *config.Config) { c.Scan.ErrorRetryInterval = time.Millisecond })
	srv.Do(func(s *clamfake.Server) { s.Down = true })
	inst.CreateRepo("py-clam-closed", "pypi", "hosted", scanSettings([]string{"clam"}, "quarantine",
		map[string]any{"blockUntilScanned": true, "blockOnError": true}))
	startWorkers(t, inst)

	whl, name := markedWheel(t, "demo", "1.0", "")
	testutil.Expect(t, uploadFile(t, inst, "py-clam-closed", name, whl), http.StatusCreated)
	c := findComponent(t, inst, "py-clam-closed", "demo", "1.0")
	s := waitState(t, inst, c.ID, "error")
	if !strings.Contains(s.Results[0].Error, "clamd is not ready") {
		t.Fatalf("error: %+v", s.Results)
	}
	url := "/repository/py-clam-closed/packages/demo/1.0/" + name
	if b := testutil.Expect(t, inst.Do("GET", url, testutil.BootstrapToken, nil), http.StatusForbidden); !strings.Contains(b, "could not be scanned") {
		t.Fatalf("body: %s", b)
	}

	srv.Do(func(s *clamfake.Server) { s.Down = false })
	if n, err := inst.App.Scan.RetryNow(context.Background()); err != nil || n != 1 {
		t.Fatalf("retries = %d, %v", n, err)
	}
	waitState(t, inst, c.ID, "clean")
	testutil.Expect(t, inst.Do("GET", url, testutil.BootstrapToken, nil), http.StatusOK)
}

// Creating, reading and testing a ClamAV scanner through the API.
func TestClamAVScannerAPI(t *testing.T) {
	srv := clamfake.New()
	defer srv.Close()
	inst := newInst(t)
	inst.JSON("POST", "/scanners", map[string]any{"name": "clam", "type": "clamav",
		"clamav": map[string]any{"url": srv.URL + "/", "concurrency": 4, "maxFileSizeMb": 2000}}, http.StatusCreated, nil)
	var got struct {
		Type   string `json:"type"`
		ClamAV struct {
			URL           string `json:"url"`
			Concurrency   int    `json:"concurrency"`
			MaxFileSizeMB int    `json:"maxFileSizeMb"`
		} `json:"clamav"`
	}
	inst.JSON("GET", "/scanners/clam", nil, http.StatusOK, &got)
	if got.Type != "clamav" || got.ClamAV.URL != srv.URL || got.ClamAV.Concurrency != 4 || got.ClamAV.MaxFileSizeMB != 2000 {
		t.Fatalf("scanner: %+v", got)
	}
	var res struct {
		OK      bool   `json:"ok"`
		Message string `json:"message"`
		Version string `json:"version"`
	}
	srv.Do(func(s *clamfake.Server) { s.SignatureDate = clamDate(5 * time.Hour) })
	inst.JSON("POST", "/scanners/clam/test", nil, http.StatusOK, &res)
	if !res.OK || res.Version != "ClamAV 1.4.3" || !strings.Contains(res.Message, "signatures 27510") ||
		!strings.Contains(res.Message, ", 5 hours old;") || !strings.Contains(res.Message, "EICAR test file is detected") {
		t.Fatalf("test: %+v", res)
	}

	// With maxSignatureAgeHours, stale signatures fail the test.
	inst.JSON("PUT", "/scanners/clam", map[string]any{"name": "clam", "type": "clamav",
		"clamav": map[string]any{"url": srv.URL, "maxSignatureAgeHours": 48}}, http.StatusOK, nil)
	var age struct {
		ClamAV struct {
			MaxSignatureAgeHours int `json:"maxSignatureAgeHours"`
		} `json:"clamav"`
	}
	if inst.JSON("GET", "/scanners/clam", nil, http.StatusOK, &age); age.ClamAV.MaxSignatureAgeHours != 48 {
		t.Fatalf("maxSignatureAgeHours: %+v", age)
	}
	srv.Do(func(s *clamfake.Server) { s.SignatureDate = clamDate(100 * time.Hour) })
	inst.JSON("POST", "/scanners/clam/test", nil, http.StatusOK, &res)
	if res.OK || !strings.Contains(res.Message, "is 4 days 4 hours old, more than maxSignatureAgeHours (48)") {
		t.Fatalf("test with stale signatures: %+v", res)
	}
	srv.Do(func(s *clamfake.Server) { s.Down = true })
	inst.JSON("POST", "/scanners/clam/test", nil, http.StatusOK, &res)
	if res.OK || !strings.Contains(res.Message, "clamd is not ready") {
		t.Fatalf("test with clamd down: %+v", res)
	}

	for _, bad := range []map[string]any{
		{},
		{"url": "tcp://clamav:3310"},
		{"url": srv.URL, "concurrency": 99},
		{"url": srv.URL, "maxFileSizeMb": -1},
		{"url": srv.URL, "maxFileSizeMb": 99999},
		{"url": srv.URL, "maxSignatureAgeHours": -1},
		{"url": srv.URL, "maxSignatureAgeHours": 8761},
		{"url": srv.URL, "caCertificate": "not a certificate"},
	} {
		inst.JSON("POST", "/scanners", map[string]any{"name": "clam2", "type": "clamav", "clamav": bad},
			http.StatusBadRequest, nil)
	}
}

// clamDate formats a time as clamd reports signature dates.
func clamDate(age time.Duration) string {
	return time.Now().UTC().Add(-age).Format("Mon Jan _2 15:04:05 2006")
}

// Signatures older than maxSignatureAgeHours fail scans: with blockOnError
// downloads stay blocked until the signatures are updated and the scan is
// retried.
func TestClamAVStaleSignatures(t *testing.T) {
	inst, srv := newClamInst(t, func(c *config.Config) { c.Scan.ErrorRetryInterval = time.Millisecond })
	inst.JSON("POST", "/scanners", map[string]any{"name": "clam-fresh", "type": "clamav",
		"clamav": map[string]any{"url": srv.URL, "maxSignatureAgeHours": 48}}, http.StatusCreated, nil)
	srv.Do(func(s *clamfake.Server) { s.SignatureDate = clamDate(10 * 24 * time.Hour) })
	inst.CreateRepo("py-clam-fresh", "pypi", "hosted", scanSettings([]string{"clam-fresh"}, "quarantine",
		map[string]any{"blockUntilScanned": true, "blockOnError": true}))
	startWorkers(t, inst)

	whl, name := markedWheel(t, "demo", "1.0", "")
	testutil.Expect(t, uploadFile(t, inst, "py-clam-fresh", name, whl), http.StatusCreated)
	c := findComponent(t, inst, "py-clam-fresh", "demo", "1.0")
	s := waitState(t, inst, c.ID, "error")
	if !strings.Contains(s.Results[0].Error, "signatures out of date: 27510 (") {
		t.Fatalf("error: %+v", s.Results)
	}
	if n := len(srv.Scans()); n != 0 {
		t.Fatalf("%d files sent with stale signatures", n)
	}
	url := "/repository/py-clam-fresh/packages/demo/1.0/" + name
	testutil.Expect(t, inst.Do("GET", url, testutil.BootstrapToken, nil), http.StatusForbidden)

	srv.Do(func(s *clamfake.Server) { s.Signature, s.SignatureDate = "27520", clamDate(time.Hour) })
	if n, err := inst.App.Scan.RetryNow(context.Background()); err != nil || n != 1 {
		t.Fatalf("retries = %d, %v", n, err)
	}
	waitState(t, inst, c.ID, "clean")
	testutil.Expect(t, inst.Do("GET", url, testutil.BootstrapToken, nil), http.StatusOK)

	// Metrics: the failed attempts and the clean scan, the file sent, and
	// when the signatures used were published.
	errs := metric(t, inst, `entrepot_scan_jobs_total{result="error",scanner="clam-fresh",type="clamav"}`)
	if errs < 1 {
		t.Errorf("failed scans: %v", errs)
	}
	for series, want := range map[string]float64{
		`entrepot_scan_jobs_total{result="clean",scanner="clam-fresh",type="clamav"}`: 1,
		`entrepot_scan_files_total{scanner="clam-fresh",source="scanned"}`:            1,
		`entrepot_scan_duration_seconds_count{scanner="clam-fresh",type="clamav"}`:    errs + 1,
	} {
		if got := metric(t, inst, series); got != want {
			t.Errorf("%s = %v, want %v", series, got, want)
		}
	}
	if ts := metric(t, inst, `entrepot_scan_signatures_timestamp_seconds{scanner="clam-fresh"}`); time.Since(time.Unix(int64(ts), 0)).Round(time.Hour) != time.Hour {
		t.Errorf("signatures timestamp %v", ts)
	}
}

// metric reads one series from /metrics (-1 if it is missing).
func metric(t *testing.T, inst *testutil.Instance, series string) float64 {
	t.Helper()
	body := testutil.Expect(t, inst.Do("GET", "/metrics", "", nil), http.StatusOK)
	for _, line := range strings.Split(body, "\n") {
		if v, ok := strings.CutPrefix(line, series+" "); ok {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				t.Fatalf("%s: %v", line, err)
			}
			return f
		}
	}
	return -1
}
