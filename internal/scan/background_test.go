package scan_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/entrepotproj/entrepot/internal/scan"
	"github.com/entrepotproj/entrepot/internal/scan/drivers/mdfake"
	"github.com/entrepotproj/entrepot/internal/testutil"
)

func outstanding(s scans, scanner string) bool {
	for _, j := range s.Jobs {
		if j.Scanner == scanner && (j.Status == "queued" || j.Status == "running") {
			return true
		}
	}
	return false
}

// Downloads don't wait for a background scanner: once the blocking scanner
// has passed the content it is served, and the background scanner's
// findings quarantine it when they arrive.
func TestBackgroundScannerDoesNotHold(t *testing.T) {
	gate := newReleaser(t)
	slow := newFakeWebhook(t, "s", func(scan.WebhookRequest) any { <-gate.ch; return criticalOr(false) })
	fast := newFakeWebhook(t, "s", cleanReport)
	inst := newInst(t)
	createHook(t, inst, "fast", fast)
	createHook(t, inst, "slow", slow)
	inst.CreateRepo("bg", "npm", "hosted", scanSettings([]string{"fast", "slow"}, "quarantine",
		map[string]any{"blockUntilScanned": true, "holdSeconds": 30, "blockOnError": true, "backgroundScanners": []string{"slow"}}))
	startWorkers(t, inst)

	url := publishNPM(t, inst, "bg", "left-pad", "1.3.0", testutil.BootstrapToken)
	c := findComponent(t, inst, "bg", "left-pad", "1.3.0")
	// Held for the blocking scanner only.
	if r := await(t, getAsync(inst, url)); r.code != http.StatusOK {
		t.Fatalf("download: %d %s", r.code, r.body)
	}
	if st := storedState(t, inst, c.ID); st != "clean" {
		t.Fatalf("state after the blocking scanner: %s", st)
	}
	if s := getScans(t, inst, c.ID); !outstanding(s, "slow") || hasResult(t, inst, c.ID, "slow") {
		t.Fatalf("the background scan should still be running: %+v", s.Jobs)
	}

	gate.release()
	s := waitState(t, inst, c.ID, "vulnerable")
	if !s.Quarantined {
		t.Fatalf("background findings did not quarantine: %+v", s)
	}
	body := testutil.Expect(t, inst.Do("GET", url, testutil.BootstrapToken, nil), http.StatusForbidden)
	if !strings.Contains(body, "CVE-2099-1") {
		t.Fatalf("body: %s", body)
	}
}

// A background scanner that finishes first does not release content the
// blocking scanner hasn't scanned yet (the repository's verdicts are strict
// even without a file scanner or blockOnError).
func TestBackgroundScannerFirstDoesNotRelease(t *testing.T) {
	gate := newReleaser(t)
	slow := newFakeWebhook(t, "s", func(req scan.WebhookRequest) any { <-gate.ch; return cleanReport(req) })
	fast := newFakeWebhook(t, "s", cleanReport)
	inst := newInst(t)
	createHook(t, inst, "fast", fast)
	createHook(t, inst, "slow", slow)
	inst.CreateRepo("bg", "npm", "hosted", scanSettings([]string{"fast", "slow"}, "quarantine",
		map[string]any{"blockUntilScanned": true, "backgroundScanners": []string{"fast"}}))
	startWorkers(t, inst)

	url := publishNPM(t, inst, "bg", "left-pad", "1.3.0", testutil.BootstrapToken)
	c := findComponent(t, inst, "bg", "left-pad", "1.3.0")
	waitFor(t, func() bool { return hasResult(t, inst, c.ID, "fast") })
	if st := storedState(t, inst, c.ID); st != "pending" {
		t.Fatalf("state after the background scanner: %s", st)
	}
	body := testutil.Expect(t, inst.Do("GET", url, testutil.BootstrapToken, nil), http.StatusForbidden)
	if !strings.Contains(body, "has not been scanned yet") {
		t.Fatalf("body: %s", body)
	}
	gate.release()
	waitState(t, inst, c.ID, "clean")
	testutil.Expect(t, inst.Do("GET", url, testutil.BootstrapToken, nil), http.StatusOK)
}

// With only background scanners nothing is held, but content is still
// scanned.
func TestOnlyBackgroundScanners(t *testing.T) {
	gate := newReleaser(t)
	slow := newFakeWebhook(t, "s", func(req scan.WebhookRequest) any { <-gate.ch; return cleanReport(req) })
	inst := newInst(t)
	createHook(t, inst, "slow", slow)
	inst.CreateRepo("bg", "npm", "hosted", scanSettings([]string{"slow"}, "quarantine",
		map[string]any{"blockUntilScanned": true, "holdSeconds": 30, "blockOnError": true, "backgroundScanners": []string{"slow"}}))
	startWorkers(t, inst)

	url := publishNPM(t, inst, "bg", "left-pad", "1.3.0", testutil.BootstrapToken)
	c := findComponent(t, inst, "bg", "left-pad", "1.3.0")
	testutil.Expect(t, inst.Do("GET", url, testutil.BootstrapToken, nil), http.StatusOK)
	if s := getScans(t, inst, c.ID); s.ScanState != "pending" || !outstanding(s, "slow") {
		t.Fatalf("scan: %s %+v", s.ScanState, s.Jobs)
	}
	gate.release()
	waitState(t, inst, c.ID, "clean")
}

// blockOnError ignores a background scanner's errors; a blocking scanner's
// error still blocks.
func TestBackgroundScannerErrors(t *testing.T) {
	broken := newFakeWebhook(t, "s", func(scan.WebhookRequest) any { return map[string]any{"error": "engine unavailable"} })
	ok := newFakeWebhook(t, "s", cleanReport)
	inst := newInst(t)
	createHook(t, inst, "broken", broken)
	createHook(t, inst, "ok", ok)
	settings := func(background string) map[string]any {
		return scanSettings([]string{"ok", "broken"}, "quarantine",
			map[string]any{"blockUntilScanned": true, "blockOnError": true, "backgroundScanners": []string{background}})
	}
	inst.CreateRepo("bg-broken", "npm", "hosted", settings("broken"))
	inst.CreateRepo("bg-ok", "npm", "hosted", settings("ok"))
	startWorkers(t, inst)

	open := publishNPM(t, inst, "bg-broken", "left-pad", "1.3.0", testutil.BootstrapToken)
	closed := publishNPM(t, inst, "bg-ok", "left-pad", "1.3.0", testutil.BootstrapToken)
	co := findComponent(t, inst, "bg-broken", "left-pad", "1.3.0")
	cc := findComponent(t, inst, "bg-ok", "left-pad", "1.3.0")
	waitFor(t, func() bool { return hasResult(t, inst, co.ID, "broken") && hasResult(t, inst, cc.ID, "broken") })
	waitFor(t, func() bool { return storedState(t, inst, co.ID) == "clean" && storedState(t, inst, cc.ID) == "error" })
	testutil.Expect(t, inst.Do("GET", open, testutil.BootstrapToken, nil), http.StatusOK)
	body := testutil.Expect(t, inst.Do("GET", closed, testutil.BootstrapToken, nil), http.StatusForbidden)
	if !strings.Contains(body, "could not be scanned") {
		t.Fatalf("body: %s", body)
	}
}

// backgroundScanners must name scanners of the repository, and round-trips.
func TestBackgroundScannersSettings(t *testing.T) {
	inst := newInst(t)
	createHook(t, inst, "a", newFakeWebhook(t, "s", cleanReport))
	createHook(t, inst, "b", newFakeWebhook(t, "s", cleanReport))
	in := scanSettings([]string{"a"}, "quarantine", map[string]any{"backgroundScanners": []string{"b"}})
	in["name"], in["format"], in["kind"], in["blobStore"] = "bad", "npm", "hosted", "default"
	b, _ := json.Marshal(in)
	resp := inst.Do("POST", "/api/v1/repositories", testutil.BootstrapToken, bytes.NewReader(b), "Content-Type", "application/json")
	body := testutil.Expect(t, resp, http.StatusBadRequest)
	if !strings.Contains(body, "scan.backgroundScanners: b is not one of scan.scanners") {
		t.Fatalf("body: %s", body)
	}
	inst.CreateRepo("good", "npm", "hosted", scanSettings([]string{"a", "b"}, "quarantine",
		map[string]any{"backgroundScanners": []string{"b", "b"}}))
	var rp struct {
		Scan struct {
			BackgroundScanners []string `json:"backgroundScanners"`
		} `json:"scan"`
	}
	inst.JSON("GET", "/repositories/good", nil, http.StatusOK, &rp)
	if len(rp.Scan.BackgroundScanners) != 1 || rp.Scan.BackgroundScanners[0] != "b" {
		t.Fatalf("backgroundScanners: %v", rp.Scan.BackgroundScanners)
	}
}

// MetaDefender in the background: a wheel the blocking scanner passed is
// served while MetaDefender analyses it; its later detection quarantines
// the wheel, and the refusal links to MetaDefender's report. Every scanned
// file links to its report, following the scanner's current webUrl.
func TestMetaDefenderBackground(t *testing.T) {
	hook := newFakeWebhook(t, "s", cleanReport)
	inst, srv := newMDInst(t)
	srv.Never = true
	createHook(t, inst, "fast", hook)
	inst.CreateRepo("py-bg", "pypi", "hosted", scanSettings([]string{"fast", "md"}, "quarantine",
		map[string]any{"blockUntilScanned": true, "holdSeconds": 30, "blockOnError": true, "backgroundScanners": []string{"md"}}))
	startWorkers(t, inst)

	evil, evilName := markedWheel(t, "evil", "1.0", "X-MDFAKE-MALWARE")
	testutil.Expect(t, uploadFile(t, inst, "py-bg", evilName, evil), http.StatusCreated)
	url := "/repository/py-bg/packages/evil/1.0/" + evilName
	if r := await(t, getAsync(inst, url)); r.code != http.StatusOK || r.body != string(evil) {
		t.Fatalf("download while MetaDefender runs: %d %s", r.code, r.body)
	}
	c := findComponent(t, inst, "py-bg", "evil", "1.0")
	if s := getScans(t, inst, c.ID); !outstanding(s, "md") {
		t.Fatalf("MetaDefender should still be running: %+v", s.Jobs)
	}

	srv.Do(func(s *mdfake.Server) { s.Never = false })
	s := waitState(t, inst, c.ID, "vulnerable")
	if !s.Quarantined {
		t.Fatalf("not quarantined: %+v", s)
	}
	res := mdResults(t, inst, c.ID)
	var dataID string
	for _, r := range res.Results {
		if r.Scanner == "md" && len(r.Files) == 1 {
			dataID = r.Files[0].DataID
		}
	}
	report := "https://md.example/#/public/process/dataId/" + dataID
	if dataID == "" {
		t.Fatalf("results: %+v", res)
	}
	body := testutil.Expect(t, inst.Do("GET", url, testutil.BootstrapToken, nil), http.StatusForbidden)
	if !strings.Contains(body, "detected by md") || !strings.Contains(body, "(report: "+report+")") {
		t.Fatalf("body: %s", body)
	}

	// A clean file links to its report too.
	good, goodName := markedWheel(t, "good", "1.0", "")
	testutil.Expect(t, uploadFile(t, inst, "py-bg", goodName, good), http.StatusCreated)
	gc := findComponent(t, inst, "py-bg", "good", "1.0")
	waitState(t, inst, gc.ID, "clean")
	reportURLs := func(id string) []string {
		var out struct {
			Results []struct {
				Scanner string `json:"scanner"`
				Files   []struct {
					DataID    string `json:"dataId"`
					ReportURL string `json:"reportUrl"`
				} `json:"files"`
			} `json:"results"`
		}
		inst.JSON("GET", "/components/"+id+"/scans", nil, http.StatusOK, &out)
		var urls []string
		for _, r := range out.Results {
			for _, f := range r.Files {
				urls = append(urls, strings.TrimSuffix(f.ReportURL, f.DataID)+"|"+f.DataID)
			}
		}
		return urls
	}
	if u := reportURLs(gc.ID); len(u) != 1 || !strings.HasPrefix(u[0], "https://md.example/#/public/process/dataId/|") || strings.HasSuffix(u[0], "|") {
		t.Fatalf("clean report links: %v", u)
	}

	// The link follows the scanner's current webUrl; without one there is none.
	setWebURL := func(web string) {
		md := map[string]any{"url": srv.URL, "rule": "Packages", "timeoutSeconds": 20}
		if web != "" {
			md["webUrl"] = web
		}
		inst.JSON("PUT", "/scanners/md", map[string]any{"name": "md", "type": "metadefender", "metadefender": md}, http.StatusOK, nil)
	}
	setWebURL("https://console.example/report/{dataId}")
	if u := reportURLs(gc.ID); len(u) != 1 || !strings.HasPrefix(u[0], "https://console.example/report/|") {
		t.Fatalf("report links after a webUrl change: %v", u)
	}
	setWebURL("")
	if u := reportURLs(gc.ID); len(u) != 1 || !strings.HasPrefix(u[0], "|") {
		t.Fatalf("report links without webUrl: %v", u)
	}
}
