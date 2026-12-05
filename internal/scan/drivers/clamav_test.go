package drivers_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/entrepotproj/entrepot/internal/scan/drivers"
	"github.com/entrepotproj/entrepot/internal/scan/drivers/clamfake"
)

func clamFile(name, label string, content []byte) drivers.File {
	sum := sha256.Sum256(content)
	return drivers.File{Name: name, Label: label, Size: int64(len(content)), SHA256: hex.EncodeToString(sum[:]),
		Open: func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(content)), nil }}
}

func newClam(t *testing.T) (*drivers.ClamAV, *clamfake.Server) {
	t.Helper()
	drivers.ResetClamAVCache()
	srv := clamfake.New()
	t.Cleanup(srv.Close)
	return &drivers.ClamAV{URL: srv.URL + "/"}, srv
}

func filesTarget(fs ...drivers.File) drivers.Target {
	return drivers.Target{Kind: drivers.KindFiles, Files: fs, Description: "test"}
}

// Each file is scanned on its own, and signature families map to threat
// kinds.
func TestClamAVScan(t *testing.T) {
	c, srv := newClam(t)
	o, err := c.Scan(context.Background(), filesTarget(
		clamFile("sha256:aaa", "layer sha256:aaa (team/app:v1)", []byte("clean layer")),
		clamFile("sha256:bbb", "layer sha256:bbb (team/app:v1)", []byte("dropper X-CLAMFAKE-MALWARE")),
		clamFile("tool.exe", "", []byte("X-CLAMFAKE-PUA")),
		clamFile("mail.eml", "", []byte("X-CLAMFAKE-HEURISTIC")),
		clamFile("huge.tar", "", []byte("X-CLAMFAKE-LIMITS")),
	))
	if err != nil {
		t.Fatal(err)
	}
	if o.ScannerVersion != "ClamAV 1.4.3" || o.DBVersion != "27510 (Wed Dec 2 08:21:04 2026)" {
		t.Fatalf("versions: %q %q", o.ScannerVersion, o.DBVersion)
	}
	if n := len(srv.Scans()); n != 5 {
		t.Fatalf("scans: %d", n)
	}
	want := map[string]string{
		"MALWARE:Win.Test.EICAR_HDB-1":                       "critical layer sha256:bbb (team/app:v1)",
		"PUA:PUA.Win.Packer.Generic":                         "high tool.exe",
		"SUSPICIOUS:Heuristics.Phishing.Email.SpoofedDomain": "critical mail.eml",
		"BLOCKED:Heuristics.Limits.Exceeded.MaxFileSize":     "critical huge.tar",
	}
	if len(o.Findings) != len(want) {
		t.Fatalf("findings: %+v", o.Findings)
	}
	for _, f := range o.Findings {
		if want[f.VulnID] != f.Severity+" "+f.Package {
			t.Errorf("finding %+v", f)
		}
	}
	if o.Files[0].Result != "OK" || o.Files[1].Result != "Win.Test.EICAR_HDB-1" || o.Files[1].Name != "layer sha256:bbb (team/app:v1)" {
		t.Fatalf("files: %+v", o.Files)
	}
	if got := srv.Scans()[0].FileName; strings.ContainsAny(got, "/\\") {
		t.Fatalf("upload name %q", got)
	}
}

// Verdicts are reused for the same content until the signatures change;
// concurrent scans of the same content are sent once.
func TestClamAVCache(t *testing.T) {
	c, srv := newClam(t)
	layer := clamFile("sha256:base", "base", []byte("shared base layer"))
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.Scan(context.Background(), filesTarget(layer)); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := len(srv.Scans()); n != 1 {
		t.Fatalf("concurrent scans sent %d times", n)
	}
	o, err := c.Scan(context.Background(), filesTarget(layer))
	if err != nil || !o.Files[0].Cached || len(srv.Scans()) != 1 {
		t.Fatalf("cached scan: %+v %v (%d sent)", o, err, len(srv.Scans()))
	}
	srv.Do(func(s *clamfake.Server) { s.Signature = "27511" })
	o, err = c.Scan(context.Background(), filesTarget(layer))
	if err != nil || o.Files[0].Cached || len(srv.Scans()) != 2 {
		t.Fatalf("after a signature update: %+v %v (%d sent)", o, err, len(srv.Scans()))
	}
}

// Size limits, errors and an unreachable clamd are errors (the job is
// retried, and with blockOnError downloads stay blocked); nothing is
// cached.
func TestClamAVErrors(t *testing.T) {
	ctx := context.Background()
	t.Run("service size limit", func(t *testing.T) {
		c, srv := newClam(t)
		srv.Do(func(s *clamfake.Server) { s.MaxFileSize = 1024 })
		for _, size := range []int{2048, 8 << 20} { // answered before or after the upload ends
			_, err := c.Scan(ctx, filesTarget(clamFile("big", "", bytes.Repeat([]byte("a"), size))))
			if err == nil || !strings.Contains(err.Error(), "MAX_FILE_SIZE") {
				t.Fatalf("%d bytes: %v", size, err)
			}
		}
	})
	t.Run("driver size limit", func(t *testing.T) {
		c, srv := newClam(t)
		c.MaxFileSize = 10
		_, err := c.Scan(ctx, filesTarget(clamFile("big", "", []byte("more than ten bytes"))))
		if !errors.Is(err, drivers.ErrClamAVTooLarge) || len(srv.Scans()) != 0 {
			t.Fatalf("%v (%d sent)", err, len(srv.Scans()))
		}
	})
	t.Run("scan error", func(t *testing.T) {
		c, srv := newClam(t)
		f := clamFile("x", "", []byte("X-CLAMFAKE-ERROR"))
		for range 2 {
			if _, err := c.Scan(ctx, filesTarget(f)); err == nil || !strings.Contains(err.Error(), "could not scan x") {
				t.Fatalf("error: %v", err)
			}
		}
		if len(srv.Scans()) != 2 {
			t.Fatalf("errors were cached: %d sent", len(srv.Scans()))
		}
	})
	t.Run("clamd down", func(t *testing.T) {
		c, srv := newClam(t)
		srv.Do(func(s *clamfake.Server) { s.Down = true })
		if _, err := c.Scan(ctx, filesTarget(clamFile("x", "", []byte("x")))); err == nil || !strings.Contains(err.Error(), "not ready") {
			t.Fatalf("down: %v", err)
		}
	})
	t.Run("content changed", func(t *testing.T) {
		c, _ := newClam(t)
		f := clamFile("x", "", []byte("original"))
		f.Open = func(context.Context) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("tampered")), nil }
		if _, err := c.Scan(ctx, filesTarget(f)); err == nil || !strings.Contains(err.Error(), "changed") {
			t.Fatalf("tampered: %v", err)
		}
	})
	t.Run("wrong target", func(t *testing.T) {
		c, _ := newClam(t)
		if _, err := c.Scan(ctx, drivers.Target{Kind: drivers.KindPackage}); err == nil {
			t.Fatal("package target accepted")
		}
	})
}

// Check scans a harmless file and the EICAR test file.
func TestClamAVCheck(t *testing.T) {
	c, srv := newClam(t)
	h, err := c.Check(context.Background())
	if err != nil || h.Version != "ClamAV 1.4.3" || !strings.HasPrefix(h.Signatures, "27510") {
		t.Fatalf("check: %+v %v", h, err)
	}
	if s := srv.Scans(); len(s) != 2 || s[0].Status != "OK" || s[1].Status != "FOUND" {
		t.Fatalf("scans: %+v", s)
	}
	srv.Do(func(s *clamfake.Server) { s.Down = true })
	if _, err := c.Check(context.Background()); err == nil {
		t.Fatal("check passed with clamd down")
	}
}

// clamDate formats a time as clamd reports signature dates.
func clamDate(age time.Duration) string {
	return time.Now().UTC().Add(-age).Format("Mon Jan _2 15:04:05 2006")
}

// Scans and checks fail, without sending anything, while the signatures are
// older than MaxSignatureAge, and pass once they are updated.
func TestClamAVSignatureAge(t *testing.T) {
	ctx := context.Background()
	c, srv := newClam(t)
	c.MaxSignatureAge = 48 * time.Hour
	f := clamFile("a.txt", "", []byte("hello"))

	srv.Do(func(s *clamfake.Server) { s.SignatureDate = clamDate(72 * time.Hour) })
	_, err := c.Scan(ctx, filesTarget(f))
	if !errors.Is(err, drivers.ErrClamAVSignaturesTooOld) || !strings.Contains(err.Error(), "signatures out of date: 27510 (") ||
		!strings.Contains(err.Error(), ") is 3 days 0 hours old, more than maxSignatureAgeHours (48)") {
		t.Fatalf("stale signatures: %v", err)
	}
	if n := len(srv.Scans()); n != 0 {
		t.Fatalf("%d files sent with stale signatures", n)
	}
	h, err := c.Check(ctx)
	if !errors.Is(err, drivers.ErrClamAVSignaturesTooOld) || h == nil || h.Age() != "3 days 0 hours old" {
		t.Fatalf("check with stale signatures: %+v %v", h, err)
	}

	srv.Do(func(s *clamfake.Server) { s.Signature, s.SignatureDate = "27513", clamDate(5*time.Hour) })
	o, err := c.Scan(ctx, filesTarget(f))
	if err != nil || !strings.HasPrefix(o.DBVersion, "27513") {
		t.Fatalf("fresh signatures: %+v %v", o, err)
	}
	if age := time.Since(o.DBTime); age < 5*time.Hour || age > 6*time.Hour {
		t.Fatalf("DBTime %v (age %v)", o.DBTime, age)
	}
	if h, err := c.Check(ctx); err != nil || h.Age() != "5 hours old" {
		t.Fatalf("check with fresh signatures: %+v %v", h, err)
	}

	// An unreadable date fails while a limit is set; without one it's
	// only reported.
	srv.Do(func(s *clamfake.Server) { s.Signature, s.SignatureDate = "27514", "" })
	if _, err := c.Scan(ctx, filesTarget(f)); err == nil || !strings.Contains(err.Error(), "cannot read the signature date") {
		t.Fatalf("no date: %v", err)
	}
	c.MaxSignatureAge = 0
	o, err = c.Scan(ctx, filesTarget(f))
	if err != nil || !o.DBTime.IsZero() {
		t.Fatalf("no date, no limit: %+v %v", o, err)
	}
	if h, err := c.Check(ctx); err != nil || h.Age() != "" {
		t.Fatalf("check without a date: %+v %v", h, err)
	}
}
