package scan

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/entrepotproj/entrepot/internal/store"
)

// Worker registry: every process running scan workers records which
// scanner types it takes and the CLI versions it finds (scan_workers), so
// administrators see what runs where, the scanner test can ask the workers
// that run the scans, and jobs nobody takes are noticed.

const (
	// workerLive is how long after its last heartbeat a worker counts as
	// running.
	workerLive = 2 * time.Minute
	// workerPruneAfter is when the row of a worker that stopped without
	// removing itself is deleted.
	workerPruneAfter = time.Hour
	// stuckQueueAfter is how long ready jobs of a scanner no worker takes
	// wait before it is logged.
	stuckQueueAfter = 5 * time.Minute
)

// cliScanner reports whether a scanner type runs a CLI on the worker (the
// others call a service over HTTP).
func cliScanner(t string) bool { return t == TypeTrivy || t == TypeGrype }

// takes reports whether this process's workers take jobs of a scanner type.
func (s *Service) takes(scannerType string) bool {
	if s.Config.Scan.Workers < 1 {
		return false
	}
	types := s.Config.Scan.ScannerTypes
	return len(types) == 0 || slices.Contains(types, scannerType)
}

// LiveWorkers returns the scan worker processes seen recently.
func (s *Service) LiveWorkers(ctx context.Context) ([]*store.ScanWorker, error) {
	return s.Store.ListScanWorkers(ctx, workerLive)
}

// ProbeWorkers asks the workers that take a CLI scanner's type to check its
// CLI now (it was created or changed), so its version shows at once.
func (s *Service) ProbeWorkers(ctx context.Context, sc *store.Scanner) {
	if !cliScanner(sc.Type) {
		return
	}
	if err := s.Store.Notify(ctx, store.ChannelScanProbe, sc.Name); err != nil {
		s.Logger.Debug("probe scan workers", "scanner", sc.Name, "err", err)
	}
}

// requestProbe asks this process's registry loop to check a scanner again
// (a scanner test on another process); it never blocks.
func (s *Service) requestProbe(payload string) {
	select {
	case s.probeReq <- payload:
	default:
	}
}

// runRegistry registers this process's workers, keeps the registration
// fresh, records scanner CLI versions (at start, every ProbeEvery and on
// request) and removes the registration when ctx ends.
func (s *Service) runRegistry(ctx context.Context) {
	host, _ := os.Hostname()
	w := &store.ScanWorker{ID: s.workerID, Host: host, EntrepotVersion: s.Version, Workers: s.Config.Scan.Workers}
	if types := s.Config.Scan.ScannerTypes; len(types) > 0 {
		w.ScannerTypes = types
	}
	register := func() {
		if err := s.Store.RegisterScanWorker(ctx, w); err != nil {
			if ctx.Err() == nil {
				s.Logger.Warn("register scan worker", "err", err)
			}
			return
		}
		s.probeAll(ctx)
	}
	// Register once this process listens for probe requests, so that every
	// registered worker answers a scanner test.
	select {
	case <-s.listening:
	case <-ctx.Done():
		return
	}
	register()
	defer func() {
		dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.Store.DeleteScanWorker(dctx, s.workerID); err != nil {
			s.Logger.Debug("remove scan worker registration", "err", err)
		}
	}()
	heartbeat := time.NewTicker(s.WorkerHeartbeat)
	defer heartbeat.Stop()
	probe := time.NewTicker(s.ProbeEvery)
	defer probe.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-heartbeat.C:
			ok, err := s.Store.TouchScanWorker(ctx, s.workerID)
			if err == nil && !ok {
				register()
			}
		case <-probe.C:
			s.probeAll(ctx)
		case payload := <-s.probeReq:
			name, request, _ := strings.Cut(payload, " ")
			s.probeOne(ctx, name, request)
		}
	}
}

// probeAll records the CLI versions of every enabled CLI scanner this
// process takes, replacing earlier probes.
func (s *Service) probeAll(ctx context.Context) {
	list, err := s.Store.ListScanners(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.Logger.Warn("probe scanners", "err", err)
		}
		return
	}
	probes := map[string]store.ScannerProbe{}
	for _, sc := range list {
		if sc.Enabled && cliScanner(sc.Type) && s.takes(sc.Type) {
			probes[sc.Name] = s.probe(ctx, sc, "")
		}
	}
	if err := s.Store.SetScanWorkerProbes(ctx, s.workerID, probes, true); err != nil && ctx.Err() == nil {
		s.Logger.Warn("record scanner versions", "err", err)
	}
}

// probeOne checks one scanner on request (the scanner test), if this
// process takes its type.
func (s *Service) probeOne(ctx context.Context, name, request string) {
	sc, err := s.Store.GetScanner(ctx, name)
	if err != nil || !cliScanner(sc.Type) || !s.takes(sc.Type) {
		return
	}
	p := s.probe(ctx, sc, request)
	if err := s.Store.SetScanWorkerProbes(ctx, s.workerID, map[string]store.ScannerProbe{name: p}, false); err != nil && ctx.Err() == nil {
		s.Logger.Warn("record scanner version", "scanner", name, "err", err)
	}
}

// probe runs a CLI scanner's version command here.
func (s *Service) probe(ctx context.Context, sc *store.Scanner, request string) (p store.ScannerProbe) {
	p.Request = request
	defer func() { p.ProbedAt = time.Now().UTC() }() // sets the named result
	ls, err := s.loadScanner(sc)
	if err != nil {
		p.Error = err.Error()
		return p
	}
	dir, err := s.workDir("probe000")
	if err != nil {
		p.Error = err.Error()
		return p
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	p.Version, p.DBVersion, err = s.driver(ls, dir).Version(ctx)
	if err != nil {
		p.Error = err.Error()
	}
	return p
}

// testOnWorkers tests a CLI scanner whose jobs this process doesn't take:
// the workers that take them check the CLI and report back.
func (s *Service) testOnWorkers(ctx context.Context, ls *loadedScanner) TestResult {
	var b [8]byte
	_, _ = rand.Read(b[:])
	request := hex.EncodeToString(b[:])
	takers := func() ([]*store.ScanWorker, error) {
		all, err := s.LiveWorkers(ctx)
		if err != nil {
			return nil, err
		}
		return slices.DeleteFunc(all, func(w *store.ScanWorker) bool { return !w.Takes(ls.Type) }), nil
	}
	workers, err := takers()
	if err != nil {
		return TestResult{Message: err.Error()}
	}
	if len(workers) == 0 {
		return TestResult{Message: fmt.Sprintf("No running scan worker takes %s jobs: its scans stay queued.", ls.Type)}
	}
	if err := s.Store.Notify(ctx, store.ChannelScanProbe, ls.Name+" "+request); err != nil {
		return TestResult{Message: err.Error()}
	}
	answered := func(w *store.ScanWorker) bool { return w.Scanners[ls.Name].Request == request }
	deadline := time.Now().Add(s.ProbeWait)
	for time.Now().Before(deadline) && !all(workers, answered) {
		select {
		case <-ctx.Done():
			return TestResult{Message: ctx.Err().Error()}
		case <-time.After(100 * time.Millisecond):
		}
		if workers, err = takers(); err != nil {
			return TestResult{Message: err.Error()}
		}
	}
	return workerTestResult(ls, workers, answered)
}

func all[T any](list []T, f func(T) bool) bool {
	for _, v := range list {
		if !f(v) {
			return false
		}
	}
	return true
}

// workerTestResult summarises the workers' answers: the test passes when at
// least one worker found the CLI.
func workerTestResult(ls *loadedScanner, workers []*store.ScanWorker, answered func(*store.ScanWorker) bool) TestResult {
	count := map[string]int{}
	db := map[string]string{}
	var problems, silent []string
	for _, w := range workers {
		p, ok := w.Scanners[ls.Name]
		switch {
		case !answered(w) && !ok:
			silent = append(silent, w.Host)
		case p.Error != "":
			problems = append(problems, w.Host+": "+p.Error)
		default:
			count[p.Version]++
			if p.DBVersion != "" {
				db[p.Version] = p.DBVersion
			}
			if !answered(w) {
				silent = append(silent, w.Host)
			}
		}
	}
	versions := make([]string, 0, len(count))
	for v := range count {
		versions = append(versions, v)
	}
	sort.Strings(versions)
	var parts []string
	for _, v := range versions {
		part := v
		if d := db[v]; d != "" {
			part += " (vulnerability DB " + d + ")"
		}
		parts = append(parts, fmt.Sprintf("%s on %s", part, plural(count[v], "scan worker")))
	}
	var msg string
	if len(parts) > 0 {
		msg = ls.Type + " " + strings.Join(parts, ", ")
	} else {
		msg = fmt.Sprintf("No scan worker could run %s", ls.Type)
	}
	if len(problems) > 0 {
		msg += "; failed on " + strings.Join(problems, "; ")
	}
	if len(silent) > 0 {
		msg += "; no answer yet from " + strings.Join(silent, ", ") + " (earlier result shown, if any)"
	}
	return TestResult{OK: len(versions) > 0, Message: msg, Version: strings.Join(versions, ", ")}
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// RunQueueMetrics exports the scan queue (entrepot_scan_jobs_queued and
// entrepot_scan_jobs_oldest_queued_seconds) every QueueEvery and logs
// scanners whose ready jobs wait with no worker taking their type. The
// server runs it, scan workers don't.
func (s *Service) RunQueueMetrics(ctx context.Context) {
	warned := map[string]time.Time{}
	s.loop(ctx, s.QueueEvery, s.QueueEvery, func(ctx context.Context) {
		stats, err := s.Store.ScanQueue(ctx)
		if err != nil {
			if ctx.Err() == nil {
				s.Logger.Debug("scan queue", "err", err)
			}
			return
		}
		scanQueued.Reset()
		scanQueueOldest.Reset()
		var workers []*store.ScanWorker
		for _, q := range stats {
			scanQueued.WithLabelValues(q.Scanner).Set(float64(q.Queued))
			scanQueueOldest.WithLabelValues(q.Scanner).Set(q.Oldest.Seconds())
			if q.Queued == 0 || q.Oldest < stuckQueueAfter || time.Since(warned[q.Scanner]) < time.Hour {
				continue
			}
			if workers == nil {
				if workers, err = s.LiveWorkers(ctx); err != nil {
					return
				}
			}
			if slices.ContainsFunc(workers, func(w *store.ScanWorker) bool { return w.Takes(q.Type) }) {
				continue
			}
			warned[q.Scanner] = time.Now()
			s.Logger.Warn("no running scan worker takes this scanner's jobs; they stay queued",
				"scanner", q.Scanner, "type", q.Type, "queued", q.Queued, "oldest", q.Oldest.Round(time.Second))
		}
	})
}

// scannerTypesLabel describes scan.scannerTypes for logs.
func scannerTypesLabel(types []string) string {
	if len(types) == 0 {
		return "all"
	}
	return strings.Join(types, ",")
}
