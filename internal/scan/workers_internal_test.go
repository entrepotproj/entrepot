package scan

import (
	"slices"
	"testing"

	"github.com/entrepotproj/entrepot/internal/config"
	"github.com/entrepotproj/entrepot/internal/store"
)

// scan.scannerTypes accepts exactly the scanner types there are.
func TestScannerTypesMatch(t *testing.T) {
	types := []string{TypeTrivy, TypeGrype, TypeWebhook, TypeMetaDefender, TypeClamAV}
	if !slices.Equal(config.ScannerTypes, types) {
		t.Fatalf("config.ScannerTypes = %v, scanner types are %v", config.ScannerTypes, types)
	}
}

// The scanner test summarises what the workers reported: versions (several
// during a rollout), failures and workers that didn't answer in time.
func TestWorkerTestResult(t *testing.T) {
	ls := &loadedScanner{Scanner: &store.Scanner{Name: "trivy", Type: TypeTrivy}}
	probe := func(req, version, db, err string) map[string]store.ScannerProbe {
		return map[string]store.ScannerProbe{"trivy": {Request: req, Version: version, DBVersion: db, Error: err}}
	}
	answered := func(w *store.ScanWorker) bool { return w.Scanners["trivy"].Request == "r1" }
	cases := []struct {
		name    string
		workers []*store.ScanWorker
		ok      bool
		msg     string
		version string
	}{
		{"one", []*store.ScanWorker{{Host: "a", Scanners: probe("r1", "0.77.0", "v2 2026-12-12", "")}},
			true, "trivy 0.77.0 (vulnerability DB v2 2026-12-12) on 1 scan worker", "0.77.0"},
		{"rollout", []*store.ScanWorker{
			{Host: "a", Scanners: probe("r1", "0.77.0", "", "")},
			{Host: "b", Scanners: probe("r1", "0.78.0", "", "")},
			{Host: "c", Scanners: probe("r1", "0.78.0", "", "")}},
			true, "trivy 0.77.0 on 1 scan worker, 0.78.0 on 2 scan workers", "0.77.0, 0.78.0"},
		{"one fails", []*store.ScanWorker{
			{Host: "a", Scanners: probe("r1", "0.77.0", "", "")},
			{Host: "b", Scanners: probe("r1", "", "", "exec: trivy: not found")}},
			true, "trivy 0.77.0 on 1 scan worker; failed on b: exec: trivy: not found", "0.77.0"},
		{"all fail", []*store.ScanWorker{{Host: "a", Scanners: probe("r1", "", "", "boom")}},
			false, "No scan worker could run trivy; failed on a: boom", ""},
		{"slow", []*store.ScanWorker{
			{Host: "a", Scanners: probe("r1", "0.77.0", "", "")},
			{Host: "b", Scanners: probe("", "0.76.0", "", "")},
			{Host: "c", Scanners: map[string]store.ScannerProbe{}}},
			true, "trivy 0.76.0 on 1 scan worker, 0.77.0 on 1 scan worker; no answer yet from b, c (earlier result shown, if any)", "0.76.0, 0.77.0"},
	}
	for _, c := range cases {
		r := workerTestResult(ls, c.workers, answered)
		if r.OK != c.ok || r.Message != c.msg || r.Version != c.version {
			t.Errorf("%s: got %+v\nwant ok=%v msg=%q version=%q", c.name, r, c.ok, c.msg, c.version)
		}
	}
}
