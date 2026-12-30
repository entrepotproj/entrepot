package scan_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/entrepotproj/entrepot/internal/testutil"
)

// Changing a repository's scanners: verdicts count only the scanners it
// uses now, and scanners added to it scan the components it already holds.

// createCleanTrivy creates a trivy scanner that finds nothing.
func createCleanTrivy(t *testing.T, inst *testutil.Instance, name string) {
	t.Helper()
	createTrivy(t, inst, name, map[string]any{"trivy": map[string]any{
		"binary": testdata(t, "fake-trivy.sh"), "extraArgs": []string{"--fake-clean"}}})
}

func setScanners(t *testing.T, inst *testutil.Instance, repoName string, scanners []string, mode string) {
	t.Helper()
	inst.JSON("PUT", "/repositories/"+repoName, map[string]any{"name": repoName, "format": "npm", "kind": "hosted",
		"blobStore": "default", "scan": map[string]any{"scanners": scanners, "mode": mode}}, http.StatusOK, nil)
}

func jobReasons(s scans) string {
	var out []string
	for _, j := range s.Jobs {
		out = append(out, j.Scanner+":"+j.Reason)
	}
	return strings.Join(out, ",")
}

func coverNow(t *testing.T, inst *testutil.Instance) int {
	t.Helper()
	n, err := inst.App.Scan.CoverNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// A repository that switches to another scanner: the new scanner scans the
// stored component, and the old scanner's findings stop counting (they are
// still shown), so the quarantine they caused is lifted.
func TestSwitchScannerReplacesVerdict(t *testing.T) {
	inst := newInst(t)
	createTrivy(t, inst, "trivy", nil)
	createCleanTrivy(t, inst, "trivy-clean")
	inst.CreateRepo("npm-q", "npm", "hosted", scanSettings([]string{"trivy"}, "quarantine", nil))
	startWorkers(t, inst)
	tarball := publishNPM(t, inst, "npm-q", "lodash", "4.17.20", testutil.BootstrapToken)
	c := findComponent(t, inst, "npm-q", "lodash", "4.17.20")
	if s := waitState(t, inst, c.ID, "vulnerable"); !s.Quarantined {
		t.Fatalf("not quarantined: %+v", s)
	}
	testutil.Expect(t, inst.Do("GET", tarball, testutil.BootstrapToken, nil), http.StatusForbidden)

	setScanners(t, inst, "npm-q", []string{"trivy-clean"}, "quarantine")
	s := waitState(t, inst, c.ID, "clean")
	if s.Quarantined || !strings.Contains(jobReasons(s), "trivy-clean:rescan") {
		t.Fatalf("after the switch: %+v", s)
	}
	counted := map[string]bool{}
	for _, r := range s.Results {
		if r.Counted == nil {
			t.Fatalf("counted missing: %+v", r)
		}
		counted[r.Scanner] = *r.Counted
		if r.Scanner == "trivy" && len(r.Findings) != 4 {
			t.Fatalf("the old scanner's findings are no longer shown: %+v", r)
		}
	}
	if len(s.Results) != 2 || counted["trivy"] || !counted["trivy-clean"] {
		t.Fatalf("results: %+v", s.Results)
	}
	testutil.Expect(t, inst.Do("GET", tarball, testutil.BootstrapToken, nil), http.StatusOK)
	if n := coverNow(t, inst); n != 0 {
		t.Fatalf("covered again: %d", n)
	}

	// Switching back counts trivy's result again (it still holds).
	setScanners(t, inst, "npm-q", []string{"trivy"}, "quarantine")
	inst.App.Repos.Invalidate("npm-q")
	if s := getScans(t, inst, c.ID); s.ScanState != "vulnerable" || !s.Quarantined {
		t.Fatalf("switched back: %+v", s)
	}
}

// A scanner added to a repository scans the components it already holds.
func TestAddedScannerScansStoredComponents(t *testing.T) {
	inst := newInst(t)
	createCleanTrivy(t, inst, "trivy-clean")
	createTrivy(t, inst, "trivy", nil)
	inst.CreateRepo("npm-a", "npm", "hosted", scanSettings([]string{"trivy-clean"}, "quarantine", nil))
	startWorkers(t, inst)
	tarball := publishNPM(t, inst, "npm-a", "lodash", "4.17.20", testutil.BootstrapToken)
	c := findComponent(t, inst, "npm-a", "lodash", "4.17.20")
	waitState(t, inst, c.ID, "clean")
	testutil.Expect(t, inst.Do("GET", tarball, testutil.BootstrapToken, nil), http.StatusOK)

	setScanners(t, inst, "npm-a", []string{"trivy-clean", "trivy"}, "quarantine")
	s := waitState(t, inst, c.ID, "vulnerable")
	if !s.Quarantined || !strings.Contains(jobReasons(s), "trivy:rescan") {
		t.Fatalf("after adding trivy: %+v", s)
	}
	testutil.Expect(t, inst.Do("GET", tarball, testutil.BootstrapToken, nil), http.StatusForbidden)
	if n := coverNow(t, inst); n != 0 {
		t.Fatalf("covered again: %d", n)
	}
}

// The periodic pass catches up when a scanner was added without the API
// (or was disabled), and leaves disabled scanners and repositories alone.
func TestCoverNow(t *testing.T) {
	inst := newInst(t)
	createCleanTrivy(t, inst, "trivy-clean")
	createTrivy(t, inst, "trivy", nil)
	inst.CreateRepo("npm-c", "npm", "hosted", scanSettings([]string{"trivy-clean"}, "warn", nil))
	// Never scanned: left to the usual rules (on demand, rescan, download).
	inst.CreateRepo("npm-unscanned", "npm", "hosted", nil)
	startWorkers(t, inst)
	publishNPM(t, inst, "npm-c", "lodash", "4.17.20", testutil.BootstrapToken)
	publishNPM(t, inst, "npm-unscanned", "lodash", "4.17.20", testutil.BootstrapToken)
	c := findComponent(t, inst, "npm-c", "lodash", "4.17.20")
	waitState(t, inst, c.ID, "clean")

	ctx := context.Background()
	setConfig := func(name, scan string) {
		t.Helper()
		if _, err := inst.App.Pool.Exec(ctx, `UPDATE repositories SET config = jsonb_set(config, '{scan}', $2::jsonb) WHERE name = $1`,
			name, scan); err != nil {
			t.Fatal(err)
		}
		inst.App.Repos.Invalidate(name)
	}
	setConfig("npm-c", `{"scanners":["trivy-clean","trivy"],"mode":"warn"}`)
	setConfig("npm-unscanned", `{"scanners":["trivy"],"mode":"warn"}`)

	inst.JSON("PUT", "/scanners/trivy", map[string]any{"name": "trivy", "type": "trivy", "enabled": false,
		"trivy": map[string]any{"binary": testdata(t, "fake-trivy.sh")}}, http.StatusOK, nil)
	if n := coverNow(t, inst); n != 0 {
		t.Fatalf("disabled scanner: %d", n)
	}
	inst.JSON("PUT", "/scanners/trivy", map[string]any{"name": "trivy", "type": "trivy", "enabled": true,
		"trivy": map[string]any{"binary": testdata(t, "fake-trivy.sh")}}, http.StatusOK, nil)
	setConfig("npm-c", `{"scanners":["trivy-clean","trivy"],"mode":"off"}`)
	if n := coverNow(t, inst); n != 0 {
		t.Fatalf("scanning off: %d", n)
	}
	setConfig("npm-c", `{"scanners":["trivy-clean","trivy"],"mode":"warn"}`)
	if n := coverNow(t, inst); n != 1 {
		t.Fatalf("cover: %d", n)
	}
	if n := coverNow(t, inst); n != 0 {
		t.Fatalf("covered twice: %d", n)
	}
	s := waitState(t, inst, c.ID, "vulnerable")
	if s.Quarantined || !strings.Contains(jobReasons(s), "trivy:rescan") {
		t.Fatalf("after the catch-up: %+v", s)
	}
}
