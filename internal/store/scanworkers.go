package store

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// ScanWorker is a process running scan workers.
type ScanWorker struct {
	ID              string
	Host            string
	EntrepotVersion string
	// ScannerTypes are the scanner types it takes (nil: every type).
	ScannerTypes []string
	Workers      int
	// Scanners are the CLI versions it found, by scanner name.
	Scanners  map[string]ScannerProbe
	StartedAt time.Time
	SeenAt    time.Time
}

// Takes reports whether the worker takes jobs of a scanner type.
func (w *ScanWorker) Takes(scannerType string) bool {
	return w.ScannerTypes == nil || slices.Contains(w.ScannerTypes, scannerType)
}

// ScannerProbe is the outcome of checking a scanner CLI on a worker.
type ScannerProbe struct {
	// Request is the scanner test the probe answers (empty for the
	// periodic ones).
	Request   string    `json:"request,omitempty"`
	Version   string    `json:"version,omitempty"`
	DBVersion string    `json:"dbVersion,omitempty"`
	Error     string    `json:"error,omitempty"`
	ProbedAt  time.Time `json:"probedAt"`
}

// RegisterScanWorker records a worker process (again), with no probes.
func (s *Store) RegisterScanWorker(ctx context.Context, w *ScanWorker) error {
	var types any
	if w.ScannerTypes != nil {
		types = w.ScannerTypes
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO scan_workers (id, host, entrepot_version, scanner_types, workers)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (id) DO UPDATE SET host = EXCLUDED.host, entrepot_version = EXCLUDED.entrepot_version,
			scanner_types = EXCLUDED.scanner_types, workers = EXCLUDED.workers, seen_at = now()`,
		w.ID, w.Host, w.EntrepotVersion, types, w.Workers)
	return mapErr(err, "register scan worker")
}

// TouchScanWorker marks a worker as seen now. It returns false when the
// worker is not registered (its row was pruned).
func (s *Store) TouchScanWorker(ctx context.Context, id string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE scan_workers SET seen_at = now() WHERE id = $1`, id)
	if err != nil {
		return false, mapErr(err, "touch scan worker")
	}
	return tag.RowsAffected() == 1, nil
}

// SetScanWorkerProbes records probes of a worker. With replace, they
// replace every earlier probe (scanners that were removed or disabled
// disappear); otherwise they are merged in.
func (s *Store) SetScanWorkerProbes(ctx context.Context, id string, probes map[string]ScannerProbe, replace bool) error {
	b, err := json.Marshal(probes)
	if err != nil {
		return err
	}
	q := `UPDATE scan_workers SET scanners = scanners || $2::jsonb, seen_at = now() WHERE id = $1`
	if replace {
		q = `UPDATE scan_workers SET scanners = $2::jsonb, seen_at = now() WHERE id = $1`
	}
	_, err = s.pool.Exec(ctx, q, id, b)
	return mapErr(err, "set scan worker probes")
}

// DeleteScanWorker removes a worker (clean shutdown).
func (s *Store) DeleteScanWorker(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM scan_workers WHERE id = $1`, id)
	return mapErr(err, "delete scan worker")
}

// ListScanWorkers returns the workers seen within the last liveWithin,
// by host.
func (s *Store) ListScanWorkers(ctx context.Context, liveWithin time.Duration) ([]*ScanWorker, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, host, entrepot_version, scanner_types, workers, scanners, started_at, seen_at
		FROM scan_workers WHERE seen_at > now() - make_interval(secs => $1) ORDER BY host, id`, liveWithin.Seconds())
	if err != nil {
		return nil, mapErr(err, "list scan workers")
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*ScanWorker, error) {
		var w ScanWorker
		var probes []byte
		if err := row.Scan(&w.ID, &w.Host, &w.EntrepotVersion, &w.ScannerTypes, &w.Workers, &probes, &w.StartedAt, &w.SeenAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(probes, &w.Scanners); err != nil {
			return nil, err
		}
		if w.Scanners == nil {
			w.Scanners = map[string]ScannerProbe{}
		}
		return &w, nil
	})
}

// PruneScanWorkers deletes workers not seen for olderThan (processes that
// stopped without removing themselves).
func (s *Store) PruneScanWorkers(ctx context.Context, olderThan time.Duration) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM scan_workers WHERE seen_at < now() - make_interval(secs => $1)`, olderThan.Seconds())
	if err != nil {
		return 0, mapErr(err, "prune scan workers")
	}
	return tag.RowsAffected(), nil
}

// ScanQueueStat is the queue of one enabled scanner: jobs ready to run and
// how long the oldest of them has been waiting.
type ScanQueueStat struct {
	Scanner string
	Type    string
	Queued  int
	Oldest  time.Duration
}

// ScanQueue returns the queue of every enabled scanner (zero when empty).
func (s *Store) ScanQueue(ctx context.Context) ([]ScanQueueStat, error) {
	rows, err := s.pool.Query(ctx, `SELECT s.name, s.type, count(j.id),
			COALESCE(EXTRACT(EPOCH FROM now() - min(j.run_after)), 0)::float8
		FROM scanners s LEFT JOIN scan_jobs j ON j.scanner_id = s.id AND j.status = 'queued' AND j.run_after <= now()
		WHERE s.enabled GROUP BY s.name, s.type ORDER BY s.name`)
	if err != nil {
		return nil, mapErr(err, "scan queue")
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (ScanQueueStat, error) {
		var q ScanQueueStat
		var oldest float64
		err := row.Scan(&q.Scanner, &q.Type, &q.Queued, &oldest)
		q.Oldest = time.Duration(oldest * float64(time.Second))
		return q, err
	})
}
