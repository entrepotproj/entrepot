package scan_test

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/entrepotproj/entrepot/internal/config"
	"github.com/entrepotproj/entrepot/internal/store"
	"github.com/entrepotproj/entrepot/internal/testutil"
)

// startPool runs scan workers that take only the given scanner types
// against web's database, like a worker pool Deployment. stop ends them
// (and their registration).
func startPool(t *testing.T, web *testutil.Instance, types ...string) (pool *testutil.Instance, stop func()) {
	t.Helper()
	pool = testutil.Reopen(t, web)
	pool.Config.Scan.Workers = 1
	pool.Config.Scan.ScannerTypes = types
	svc := pool.App.Scan
	svc.RetryBackoff = 50 * time.Millisecond
	svc.ReapEvery = time.Hour
	svc.RescanEvery = time.Hour
	svc.Version = "1.9.0-test"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { svc.Run(ctx); close(done) }()
	var stopped bool
	stop = func() {
		if !stopped {
			stopped = true
			cancel()
			<-done
		}
	}
	t.Cleanup(stop)
	return pool, stop
}

type scanWorker struct {
	ID              string    `json:"id"`
	Host            string    `json:"host"`
	EntrepotVersion string    `json:"entrepotVersion"`
	ScannerTypes    []string  `json:"scannerTypes"`
	Workers         int       `json:"workers"`
	StartedAt       time.Time `json:"startedAt"`
	SeenAt          time.Time `json:"seenAt"`
	Scanners        []struct {
		Name      string    `json:"name"`
		Version   string    `json:"version"`
		DBVersion string    `json:"dbVersion"`
		Error     string    `json:"error"`
		ProbedAt  time.Time `json:"probedAt"`
	} `json:"scanners"`
}

func scanWorkers(t *testing.T, inst *testutil.Instance) []scanWorker {
	t.Helper()
	var ws []scanWorker
	inst.JSON("GET", "/scan-workers", nil, http.StatusOK, &ws)
	return ws
}

// waitWorkers waits until n scan workers are registered with their probes.
func waitWorkers(t *testing.T, inst *testutil.Instance, n int) []scanWorker {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var ws []scanWorker
	for time.Now().Before(deadline) {
		ws = scanWorkers(t, inst)
		probed := true
		for _, w := range ws {
			probed = probed && len(w.Scanners) > 0
		}
		if len(ws) == n && probed {
			return ws
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("want %d registered scan workers, have %+v", n, ws)
	return nil
}

// A worker pool takes only the jobs of its scanner types: grype jobs wait
// for no trivy worker and trivy jobs stay queued until a trivy worker runs.
func TestWorkerPoolsTakeOnlyTheirTypes(t *testing.T) {
	web := newInst(t, func(c *config.Config) { c.Scan.Workers = 0 })
	web.JSON("POST", "/scanners", map[string]any{"name": "grype", "type": "grype",
		"grype": map[string]any{"binary": testdata(t, "fake-grype.sh")}}, http.StatusCreated, nil)
	createTrivy(t, web, "trivy", nil)
	web.CreateRepo("npm-pools", "npm", "hosted", scanSettings([]string{"grype", "trivy"}, "warn", map[string]any{"severityThreshold": "low"}))
	startWorkers(t, web) // no workers: only the listener and timers

	startPool(t, web, "grype")
	publishNPM(t, web, "npm-pools", "lodash", "4.17.20", testutil.BootstrapToken)
	c := findComponent(t, web, "npm-pools", "lodash", "4.17.20")

	// grype's result arrives; trivy's job is left alone.
	deadline := time.Now().Add(20 * time.Second)
	var s scans
	for time.Now().Before(deadline) {
		s = getScans(t, web, c.ID)
		if len(s.Results) == 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(s.Results) != 1 || s.Results[0].Scanner != "grype" || s.Results[0].Status != "ok" {
		t.Fatalf("grype result: %+v", s)
	}
	time.Sleep(500 * time.Millisecond) // ten poll intervals of the grype worker
	s = getScans(t, web, c.ID)
	trivyQueued := false
	for _, j := range s.Jobs {
		if j.Scanner == "trivy" {
			trivyQueued = j.Status == "queued" && j.Attempts == 0
		}
	}
	if len(s.Results) != 1 || !trivyQueued {
		t.Fatalf("a grype-only worker touched the trivy job: %+v", s)
	}

	// A trivy worker runs it.
	startPool(t, web, "trivy")
	s = waitState(t, web, c.ID, "vulnerable")
	if len(s.Results) != 2 {
		t.Fatalf("results: %+v", s)
	}

	// Both pools are registered with their types and CLI versions.
	ws := waitWorkers(t, web, 2)
	byType := map[string]scanWorker{}
	for _, w := range ws {
		if len(w.ScannerTypes) != 1 || w.Workers != 1 || w.EntrepotVersion != "1.9.0-test" || w.Host == "" {
			t.Fatalf("worker: %+v", w)
		}
		byType[w.ScannerTypes[0]] = w
	}
	g, tr := byType["grype"], byType["trivy"]
	if len(g.Scanners) != 1 || g.Scanners[0].Name != "grype" || g.Scanners[0].Version != "0.86.1" || g.Scanners[0].Error != "" {
		t.Fatalf("grype worker probes: %+v", g)
	}
	if len(tr.Scanners) != 1 || tr.Scanners[0].Name != "trivy" || tr.Scanners[0].Version != "0.99.0-fake" ||
		!strings.HasPrefix(tr.Scanners[0].DBVersion, "v2") {
		t.Fatalf("trivy worker probes: %+v", tr)
	}
	for _, w := range ws {
		if p := w.Scanners[0].ProbedAt; time.Since(p) > time.Minute || time.Until(p) > time.Second {
			t.Fatalf("%s probed at %v", w.Scanners[0].Name, p)
		}
	}

	dev := web.Token("dev", "developer", "*")
	testutil.Expect(t, web.Do("GET", "/api/v1/scan-workers", dev, nil), http.StatusForbidden)
}

// The scanner test of a CLI scanner whose jobs the server doesn't take asks
// the workers that take them.
func TestScannerTestOnWorkers(t *testing.T) {
	web := newInst(t, func(c *config.Config) { c.Scan.Workers = 0 })
	web.App.Scan.ProbeWait = 5 * time.Second
	grype := func(binary string) map[string]any {
		return map[string]any{"name": "grype", "type": "grype", "grype": map[string]any{"binary": binary}}
	}
	web.JSON("POST", "/scanners", grype(testdata(t, "fake-grype.sh")), http.StatusCreated, nil)
	startWorkers(t, web)
	type result struct {
		OK      bool   `json:"ok"`
		Message string `json:"message"`
		Version string `json:"version"`
	}
	test := func() result {
		var r result
		web.JSON("POST", "/scanners/grype/test", nil, http.StatusOK, &r)
		return r
	}

	if r := test(); r.OK || r.Message != "No running scan worker takes grype jobs: its scans stay queued." {
		t.Fatalf("no worker: %+v", r)
	}
	// A worker for another type doesn't count.
	_, stopTrivy := startPool(t, web, "trivy", "clamav")
	waitRegistered(t, web, 1)
	if r := test(); r.OK || !strings.Contains(r.Message, "No running scan worker takes grype jobs") {
		t.Fatalf("trivy worker only: %+v", r)
	}
	stopTrivy()

	_, stop1 := startPool(t, web, "grype")
	waitRegistered(t, web, 1)
	if r := test(); !r.OK || r.Version != "0.86.1" || r.Message != "grype 0.86.1 on 1 scan worker" {
		t.Fatalf("one worker: %+v", r)
	}
	startPool(t, web) // every type
	waitRegistered(t, web, 2)
	if r := test(); !r.OK || r.Message != "grype 0.86.1 on 2 scan workers" {
		t.Fatalf("two workers: %+v", r)
	}

	// The CLI is missing on the workers: they check it as soon as the
	// scanner changes, and the test reports why.
	web.JSON("PUT", "/scanners/grype", grype("/nonexistent/grype"), http.StatusOK, nil)
	deadline := time.Now().Add(10 * time.Second)
	for {
		failing := 0
		for _, w := range scanWorkers(t, web) {
			if len(w.Scanners) == 1 && strings.Contains(w.Scanners[0].Error, "nonexistent/grype") {
				failing++
			}
		}
		if failing == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("workers did not check the changed scanner: %+v", scanWorkers(t, web))
		}
		time.Sleep(50 * time.Millisecond)
	}
	r := test()
	if r.OK || !regexp.MustCompile(`^No scan worker could run grype; failed on .+: .*nonexistent/grype.*; .+: .*nonexistent/grype`).MatchString(r.Message) {
		t.Fatalf("missing CLI: %+v", r)
	}

	// A stopped worker removes its registration.
	web.JSON("PUT", "/scanners/grype", grype(testdata(t, "fake-grype.sh")), http.StatusOK, nil)
	stop1()
	waitRegistered(t, web, 1)
	if r := test(); !r.OK || r.Message != "grype 0.86.1 on 1 scan worker" {
		t.Fatalf("after one stopped: %+v", r)
	}
}

// waitRegistered waits until n scan workers are registered.
func waitRegistered(t *testing.T, inst *testutil.Instance, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if len(scanWorkers(t, inst)) == n {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("want %d registered scan workers, have %+v", n, scanWorkers(t, inst))
}

// Registrations not renewed for two minutes don't count and are pruned
// after an hour. The rows are written here, not by running workers, which
// renew their own (a worker's first probes land just after it registers).
func TestStaleScanWorkers(t *testing.T) {
	web := newInst(t, func(c *config.Config) { c.Scan.Workers = 0 })
	ctx := context.Background()
	for _, id := range []string{"fresh", "stale"} {
		if err := web.App.Store.RegisterScanWorker(ctx, &store.ScanWorker{ID: id, Host: "h-" + id,
			EntrepotVersion: "1.9.0-test", ScannerTypes: []string{"grype"}, Workers: 1}); err != nil {
			t.Fatal(err)
		}
	}
	exec := func(q string) {
		t.Helper()
		if _, err := web.App.Pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE scan_workers SET seen_at = now() - interval '3 minutes' WHERE id = 'stale'`)
	if ws := scanWorkers(t, web); len(ws) != 1 || ws[0].ID != "fresh" {
		t.Fatalf("want only the fresh worker listed: %+v", ws)
	}
	exec(`UPDATE scan_workers SET seen_at = now() - interval '2 hours' WHERE id = 'stale'`)
	if n, err := web.App.Store.PruneScanWorkers(ctx, time.Hour); err != nil || n != 1 {
		t.Fatalf("prune: %d %v", n, err)
	}
	var left []string
	if err := web.App.Pool.QueryRow(ctx, `SELECT array_agg(id) FROM scan_workers`).Scan(&left); err != nil || len(left) != 1 || left[0] != "fresh" {
		t.Fatalf("after prune: %v %v", left, err)
	}
}

// A worker registers again when its row is gone (pruned while it was
// unreachable).
func TestScanWorkerReregisters(t *testing.T) {
	web := newInst(t, func(c *config.Config) { c.Scan.Workers = 0 })
	reopened := testutil.Reopen(t, web)
	reopened.Config.Scan.Workers = 1
	reopened.App.Scan.WorkerHeartbeat = 50 * time.Millisecond
	reopened.App.Scan.ReapEvery = time.Hour
	reopened.App.Scan.RescanEvery = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { reopened.App.Scan.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	waitRegistered(t, web, 1)
	if _, err := web.App.Pool.Exec(context.Background(), `DELETE FROM scan_workers`); err != nil {
		t.Fatal(err)
	}
	waitRegistered(t, web, 1)
}

// The server exports the queue of every enabled scanner.
func TestScanQueueMetrics(t *testing.T) {
	web := newInst(t, func(c *config.Config) { c.Scan.Workers = 0 })
	web.JSON("POST", "/scanners", map[string]any{"name": "grype-queue", "type": "grype",
		"grype": map[string]any{"binary": testdata(t, "fake-grype.sh")}}, http.StatusCreated, nil)
	createTrivy(t, web, "trivy-queue", nil)
	web.CreateRepo("npm-queue", "npm", "hosted", scanSettings([]string{"grype-queue"}, "warn", nil))
	publishNPM(t, web, "npm-queue", "left-pad", "1.3.0", testutil.BootstrapToken)
	publishNPM(t, web, "npm-queue", "right-pad", "1.0.0", testutil.BootstrapToken)

	web.App.Scan.QueueEvery = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { web.App.Scan.RunQueueMetrics(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	want := []string{`entrepot_scan_jobs_queued{scanner="grype-queue"} 2`, `entrepot_scan_jobs_queued{scanner="trivy-queue"} 0`,
		`entrepot_scan_jobs_oldest_queued_seconds{scanner="trivy-queue"} 0`}
	deadline := time.Now().Add(10 * time.Second)
	var body string
	for time.Now().Before(deadline) {
		resp, err := http.Get(web.URL + "/metrics")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		body = string(b)
		ok := true
		for _, w := range want {
			ok = ok && strings.Contains(body, w)
		}
		if ok && regexp.MustCompile(`entrepot_scan_jobs_oldest_queued_seconds\{scanner="grype-queue"\} [0-9.e+-]+`).MatchString(body) &&
			!strings.Contains(body, `entrepot_scan_jobs_oldest_queued_seconds{scanner="grype-queue"} 0`+"\n") {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("queue metrics missing or wrong:\n%s", grepLines(body, "entrepot_scan_jobs_"))
}

func grepLines(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
