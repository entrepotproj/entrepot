// Package scan implements the component scanning pipeline.
//
// Components are queued for scanning (scan_jobs) when they are uploaded or
// first cached by a proxy, on demand, and periodically for rescans. Workers
// claim jobs with FOR UPDATE SKIP LOCKED under a lease that is extended by
// heartbeats while a scan runs; expired leases are reclaimed and failed
// jobs are retried with exponential backoff. Drivers run the Trivy or Grype
// CLI against a CycloneDX SBOM (packages) or an OCI image layout (Docker
// images), or hand the job to a webhook scanner that calls back with
// results. Each completed job stores a scan_results row with findings; the
// component verdict (scan_state, quarantined) is derived from the latest
// result of every scanner minus active waivers, and is what the download
// gate (repo.Service.QuarantineCheck) consults. Results of components
// published by GitLab CI jobs are reported back as commit statuses and
// merge request notes.
package scan

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/entrepotproj/entrepot/internal/config"
	"github.com/entrepotproj/entrepot/internal/format"
	"github.com/entrepotproj/entrepot/internal/httpx"
	"github.com/entrepotproj/entrepot/internal/repo"
	"github.com/entrepotproj/entrepot/internal/secrets"
	"github.com/entrepotproj/entrepot/internal/store"
)

// Deps are the services the pipeline uses.
type Deps struct {
	Config  *config.Config
	Store   *store.Store
	Repos   *repo.Service
	Formats *format.Registry
	Secrets *secrets.Box
	URLs    httpx.URLs
	Logger  *slog.Logger
}

// Service is the scanning pipeline. The exported tunables may be changed
// before Run (tests shorten them).
type Service struct {
	Deps

	// MaxAttempts before a job is marked failed (default 3).
	MaxAttempts int
	// RetryBackoff is the delay before the first retry; it doubles with
	// every attempt (default 30s, capped at 1h).
	RetryBackoff time.Duration
	// Lease is how long a worker holds a job between heartbeats (default 2m).
	Lease time.Duration
	// RescanEvery is the scheduler period (default 5m).
	RescanEvery time.Duration
	// RescanBatch bounds rescans enqueued per scanner and period (default 200).
	RescanBatch int
	// ReapEvery is how often expired leases are reclaimed (default 15s).
	ReapEvery time.Duration
	// HTTP is used for webhook scanners and GitLab feedback.
	HTTP *http.Client
	// FilePollMin, FilePollMax and FileBusyBackoff tune how file scanners
	// (MetaDefender) poll for results and back off while the scanner is
	// busy (defaults 250ms, 2s and 1s; tests shorten them).
	FilePollMin, FilePollMax, FileBusyBackoff time.Duration
	// Version is the Entrepot version workers register with.
	Version string
	// WorkerHeartbeat is how often a process with workers renews its
	// registration (default 30s); ProbeEvery how often it checks its
	// scanner CLIs' versions again (default 15m).
	WorkerHeartbeat, ProbeEvery time.Duration
	// ProbeWait bounds how long a scanner test waits for the workers that
	// take the scanner's type to answer (default 20s).
	ProbeWait time.Duration
	// QueueEvery is how often RunQueueMetrics reads the queue (default 15s).
	QueueEvery time.Duration

	workerID string
	wake     chan struct{}
	probeReq chan string
	// listening is closed once the first LISTEN for scan notifications
	// succeeded: from then on this process hears probe requests.
	listening     chan struct{}
	listeningOnce sync.Once

	mu         sync.Mutex
	reasons    map[string]reasonEntry
	scannerIdx *scannerIndex
	holds      *holdHub
	// fileClients are the HTTP clients of file scanners, by CA bundle.
	fileClients map[string]*http.Client
	feedback    sync.WaitGroup
	// waiverLast is when expired waivers were last looked for.
	waiverLast time.Time
}

func New(d Deps) *Service {
	host, _ := os.Hostname()
	var b [3]byte
	_, _ = rand.Read(b[:])
	return &Service{
		Deps:            d,
		MaxAttempts:     3,
		RetryBackoff:    30 * time.Second,
		Lease:           2 * time.Minute,
		RescanEvery:     5 * time.Minute,
		RescanBatch:     200,
		ReapEvery:       15 * time.Second,
		HTTP:            &http.Client{Timeout: 30 * time.Second},
		WorkerHeartbeat: 30 * time.Second,
		ProbeEvery:      15 * time.Minute,
		ProbeWait:       20 * time.Second,
		QueueEvery:      15 * time.Second,
		workerID:        fmt.Sprintf("%s-%d-%s", host, os.Getpid(), hex.EncodeToString(b[:])),
		wake:            make(chan struct{}, 1),
		probeReq:        make(chan string, 16),
		listening:       make(chan struct{}),
		reasons:         map[string]reasonEntry{},
		holds:           newHoldHub(maxHolds(d.Config)),
	}
}

func maxHolds(c *config.Config) int {
	if c == nil || c.Scan.MaxHolds == 0 {
		return 1000
	}
	return c.Scan.MaxHolds
}

// Attach registers repository hooks: jobs are enqueued when components are
// stored, and downloads pass the quarantine gate.
func (s *Service) Attach() {
	s.Repos.OnComponentStored(s.onStored)
	s.Repos.QuarantineCheck = s.QuarantineCheck
}

// onStored enqueues scans for a stored component (one INSERT). In
// repositories with strict verdicts, new or changed content also makes the
// component pending until it is scanned again.
func (s *Service) onStored(ctx context.Context, ev repo.StoredEvent) {
	sc := ev.Repository.Cfg.Scan
	if !sc.Enabled() || !ev.Changed || ev.ComponentID == "" {
		return
	}
	reason := "upload"
	if ev.Cached {
		if !sc.ScanOnProxyFetch() {
			return
		}
		reason = "proxy"
	} else if !sc.ScanOnUpload() {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	n, err := s.Store.EnqueueScans(ctx, ev.ComponentID, sc.Scanners, reason)
	if err != nil {
		s.Logger.Error("enqueue scan", "repository", ev.Repository.Name, "component", ev.ComponentID, "err", err)
		return
	}
	if n > 0 {
		s.notifyJobs(ctx)
	}
	if ev.Sidecar {
		return
	}
	if _, strict, err := s.strictConfig(ctx, sc); err != nil {
		s.Logger.Warn("scan settings", "repository", ev.Repository.Name, "err", err)
	} else if strict {
		// A job that is already running scans the previous content; its
		// result is stale and the component is queued again (afterResult).
		if _, err := s.Store.MarkComponentPending(ctx, ev.ComponentID); err != nil {
			s.Logger.Error("mark component pending", "component", ev.ComponentID, "err", err)
		}
	}
}

// Enqueue queues scans of a component by the named scanners and returns
// its outstanding jobs for them.
func (s *Service) Enqueue(ctx context.Context, componentID string, scanners []string, reason string) ([]*store.ScanJob, error) {
	n, err := s.Store.EnqueueScans(ctx, componentID, scanners, reason)
	if err != nil {
		return nil, err
	}
	if n > 0 {
		s.notifyJobs(ctx)
	}
	return s.Store.OutstandingJobs(ctx, componentID, scanners)
}

// notify wakes an idle worker of this process.
func (s *Service) notify() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// notifyJobs wakes idle workers here and, through a Postgres notification,
// in other processes (a separate scan-worker deployment), so they don't
// wait for their next poll.
func (s *Service) notifyJobs(ctx context.Context) {
	s.notify()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := s.Store.Notify(ctx, store.ChannelScanJobs, ""); err != nil {
		s.Logger.Debug("notify scan jobs", "err", err)
	}
}

// listen relays Postgres notifications: verdict changes wake held
// downloads, queued jobs wake this process's workers, and scanner tests
// ask them to check their scanner CLIs.
func (s *Service) listen(ctx context.Context) {
	var lost bool
	s.Store.Listen(ctx, []string{store.ChannelScanVerdict, store.ChannelScanJobs, store.ChannelScanProbe}, func(channel, payload string) {
		switch channel {
		case store.ChannelScanVerdict:
			s.holds.signal(payload)
		case store.ChannelScanJobs:
			s.notify()
		case store.ChannelScanProbe:
			if s.Config.Scan.Workers > 0 {
				s.requestProbe(payload)
			}
		}
	}, func(err error) {
		if err == nil {
			s.listeningOnce.Do(func() { close(s.listening) })
		}
		if err != nil {
			if !lost {
				s.Logger.Warn("scan notifications lost; held downloads poll until reconnected", "err", err)
			}
			lost = true
			return
		}
		if lost {
			s.Logger.Info("scan notifications reconnected")
		}
		lost = false
	})
}

// Run starts the workers (scan.workers of them), the rescan scheduler and
// the lease reaper, and returns when ctx is cancelled and they stopped.
func (s *Service) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for i := 0; i < s.Config.Scan.Workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			s.worker(ctx, fmt.Sprintf("%s/%d", s.workerID, n))
		}(i)
	}
	if s.Config.Scan.Workers > 0 {
		s.Logger.Info("scan workers started", "workers", s.Config.Scan.Workers, "id", s.workerID,
			"scannerTypes", scannerTypesLabel(s.Config.Scan.ScannerTypes))
		wg.Add(1)
		go func() { defer wg.Done(); s.runRegistry(ctx) }()
	}
	wg.Add(3)
	go func() { defer wg.Done(); s.listen(ctx) }()
	go func() { defer wg.Done(); s.loop(ctx, s.RescanEvery, time.Minute, s.rescanTick) }()
	go func() { defer wg.Done(); s.loop(ctx, s.ReapEvery, s.ReapEvery, s.reapTick) }()
	wg.Wait()
	s.feedback.Wait()
}

func (s *Service) loop(ctx context.Context, every, first time.Duration, fn func(ctx context.Context)) {
	if first > every {
		first = every
	}
	t := time.NewTimer(first)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		fn(ctx)
		t.Reset(every)
	}
}

func (s *Service) pollInterval() time.Duration {
	if p := s.Config.Scan.PollInterval; p > 0 {
		return p
	}
	return 2 * time.Second
}

func (s *Service) worker(ctx context.Context, id string) {
	for ctx.Err() == nil {
		job, err := s.Store.ClaimScanJob(ctx, id, s.Lease, s.Config.Scan.ScannerTypes)
		if err != nil {
			if ctx.Err() == nil {
				s.Logger.Error("claim scan job", "err", err)
			}
		}
		if job == nil {
			select {
			case <-ctx.Done():
				return
			case <-s.wake:
			case <-time.After(s.pollInterval()):
			}
			continue
		}
		// More jobs may be ready: let another idle worker look too.
		s.notify()
		s.process(ctx, id, job)
	}
}

func (s *Service) backoff(attempts int) time.Duration {
	d := s.RetryBackoff
	for i := 1; i < attempts && d < time.Hour; i++ {
		d *= 2
	}
	if d > time.Hour {
		d = time.Hour
	}
	return d
}

func (s *Service) rescanTick(ctx context.Context) {
	if _, err := s.RescanNow(ctx); err != nil && ctx.Err() == nil {
		s.Logger.Error("schedule rescans", "err", err)
	}
	if _, err := s.CoverNow(ctx); err != nil && ctx.Err() == nil {
		s.Logger.Error("schedule scans for scanners new to repositories", "err", err)
	}
	if _, err := s.RetryNow(ctx); err != nil && ctx.Err() == nil {
		s.Logger.Error("schedule scan retries", "err", err)
	}
}

// RetryNow queues scans again for components whose latest result from a
// scanner covers older content than they hold (a rescan that was never
// queued) and, in repositories with blockOnError, whose latest result is an
// error older than scan.errorRetryInterval. It returns the number of jobs
// queued.
func (s *Service) RetryNow(ctx context.Context) (int, error) {
	scanners, err := s.Store.ListScanners(ctx)
	if err != nil {
		return 0, err
	}
	age := s.Config.Scan.ErrorRetryInterval
	total := 0
	for _, sc := range scanners {
		if !sc.Enabled {
			continue
		}
		cands, err := s.Store.RetryCandidates(ctx, sc.ID, age, s.RescanBatch)
		if err != nil {
			return total, err
		}
		for _, cand := range cands {
			c, err := s.Store.GetComponent(ctx, cand.ComponentID)
			if err != nil {
				continue
			}
			rp, err := s.Repos.Get(ctx, c.Repository)
			if err != nil || !rp.Cfg.Scan.Enabled() || !contains(rp.Cfg.Scan.Scanners, sc.Name) {
				continue
			}
			if cand.Errored && !rp.Cfg.Scan.BlockOnError {
				continue
			}
			n, err := s.Store.EnqueueScans(ctx, c.ID, []string{sc.Name}, "retry")
			if err != nil {
				return total, err
			}
			total += n
		}
	}
	if total > 0 {
		s.Logger.Info("scan retries queued", "jobs", total)
		s.notifyJobs(ctx)
	}
	return total, nil
}

// RescanNow enqueues rescans for components whose latest result from a
// scanner with rescanIntervalHours > 0 is older than that interval (at most
// RescanBatch per scanner). It returns the number of jobs queued.
func (s *Service) RescanNow(ctx context.Context) (int, error) {
	scanners, err := s.Store.ListScanners(ctx)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, sc := range scanners {
		cfg, err := ParseScannerConfig(sc.Config)
		if err != nil || !sc.Enabled || cfg.RescanIntervalHours <= 0 {
			continue
		}
		ids, err := s.Store.RescanCandidates(ctx, sc.ID, time.Duration(cfg.RescanIntervalHours)*time.Hour, s.RescanBatch)
		if err != nil {
			return total, err
		}
		for _, id := range ids {
			c, err := s.Store.GetComponent(ctx, id)
			if err != nil {
				continue
			}
			rp, err := s.Repos.Get(ctx, c.Repository)
			if err != nil || !rp.Cfg.Scan.Enabled() || !contains(rp.Cfg.Scan.Scanners, sc.Name) {
				continue
			}
			n, err := s.Store.EnqueueScans(ctx, id, []string{sc.Name}, "rescan")
			if err != nil {
				return total, err
			}
			total += n
		}
	}
	if total > 0 {
		s.Logger.Info("rescans queued", "jobs", total)
		s.notifyJobs(ctx)
	}
	return total, nil
}

// coverBatch is the number of components queued or evaluated per statement
// when a repository's scan settings change.
const coverBatch = 500

// CoverNow queues scans by each enabled scanner of the components it hasn't
// scanned in the repositories that use it, when other scanners have (at
// most RescanBatch per scanner): a scanner added to a repository, or one
// that was disabled for a while, catches up with the components stored
// before. It returns the number of jobs queued.
func (s *Service) CoverNow(ctx context.Context) (int, error) {
	scanners, err := s.Store.ListScanners(ctx)
	if err != nil {
		return 0, err
	}
	repos, err := s.Store.ListRepositories(ctx)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, sc := range scanners {
		if !sc.Enabled {
			continue
		}
		budget := s.RescanBatch
		for _, r := range repos {
			if budget <= 0 || ctx.Err() != nil {
				break
			}
			if r.Kind == repo.KindGroup {
				continue
			}
			rp, err := s.Repos.Get(ctx, r.Name)
			if err != nil || !rp.Cfg.Scan.Enabled() || !contains(rp.Cfg.Scan.Scanners, sc.Name) {
				continue
			}
			n, err := s.cover(ctx, rp.ID, sc, budget)
			total += n
			budget -= n
			if err != nil {
				return total, err
			}
		}
	}
	if total > 0 {
		s.Logger.Info("scans queued for scanners new to repositories", "jobs", total)
		s.notifyJobs(ctx)
	}
	return total, nil
}

// cover queues scans by scanner of up to limit components of a repository
// that other scanners have scanned and it hasn't.
func (s *Service) cover(ctx context.Context, repositoryID string, sc *store.Scanner, limit int) (int, error) {
	ids, err := s.Store.UncoveredComponents(ctx, repositoryID, sc.ID, limit)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, id := range ids {
		n, err := s.Store.EnqueueScans(ctx, id, []string{sc.Name}, "rescan")
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// ApplyScanSettings brings the components a repository already holds in
// line with its current scan settings, after they changed: scanners added
// to the repository scan the components the other scanners have scanned,
// and verdicts that depended on a removed scanner, the mode or the
// threshold are evaluated again. Clean and unscanned verdicts are left
// until a scan completes (removing a scanner or relaxing the policy can't
// add findings). It is safe to run on several replicas.
func (s *Service) ApplyScanSettings(ctx context.Context, repositoryID string) error {
	unlock, err := s.Store.AdvisoryLock(ctx, "scan-settings:"+repositoryID)
	if err != nil {
		return err
	}
	defer unlock()
	// The settings as they are now (another change may have come first).
	rp, err := s.Repos.GetByID(ctx, repositoryID)
	if err != nil {
		return err
	}
	queued, evaluated := 0, 0
	if rp.Cfg.Scan.Enabled() && !rp.IsGroup() {
		scanners, err := s.Store.ListScanners(ctx)
		if err != nil {
			return err
		}
		for _, sc := range scanners {
			if !sc.Enabled || !contains(rp.Cfg.Scan.Scanners, sc.Name) {
				continue
			}
			for ctx.Err() == nil {
				n, err := s.cover(ctx, rp.ID, sc, coverBatch)
				queued += n
				if n > 0 {
					s.notifyJobs(ctx)
				}
				if err != nil {
					return err
				}
				if n < coverBatch {
					break
				}
			}
		}
	}
	for after := ""; ctx.Err() == nil; {
		ids, err := s.Store.FlaggedComponents(ctx, rp.ID, after, coverBatch)
		if err != nil {
			return err
		}
		for _, id := range ids {
			if _, _, _, err := s.Evaluate(ctx, id); err != nil && ctx.Err() == nil {
				s.Logger.Warn("re-evaluate component", "component", id, "err", err)
			}
			evaluated++
		}
		if len(ids) < coverBatch {
			break
		}
		after = ids[len(ids)-1]
	}
	if queued > 0 || evaluated > 0 {
		s.Logger.Info("scan settings applied to stored components", "repository", rp.Name,
			"scansQueued", queued, "reevaluated", evaluated)
	}
	return ctx.Err()
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// rawBackfillBatch is the number of raw files linked to components per
// statement.
const rawBackfillBatch = 500

// BackfillRaw gives the files of a raw repository with scanning enabled
// that have no component one (named after the path), so they can be
// scanned and gated. It is idempotent and safe to run on several replicas.
func (s *Service) BackfillRaw(ctx context.Context, rp *repo.Repository) (int, error) {
	if rp.Format != "raw" || rp.IsGroup() || !rp.Cfg.Scan.Enabled() {
		return 0, nil
	}
	unlock, err := s.Store.AdvisoryLock(ctx, "raw-backfill:"+rp.ID)
	if err != nil {
		return 0, err
	}
	defer unlock()
	total := 0
	for ctx.Err() == nil {
		n, err := s.Store.BackfillRawComponents(ctx, rp.ID, rawBackfillBatch)
		if err != nil {
			return total, err
		}
		total += n
		if n < rawBackfillBatch {
			break
		}
	}
	if total > 0 {
		s.Logger.Info("raw files linked to components for scanning", "repository", rp.Name, "files", total)
	}
	return total, ctx.Err()
}
