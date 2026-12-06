package scan

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/entrepotproj/entrepot/internal/scan/drivers"
)

// Scan metrics, for the scans this process runs itself (every type but
// webhook, whose results arrive by callback).
var (
	scanJobs = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "entrepot_scan_jobs_total",
		Help: "Scans run by this process, by scanner, type and result (clean, findings, unsupported, error). Webhook scanners are not counted.",
	}, []string{"scanner", "type", "result"})
	scanDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "entrepot_scan_duration_seconds",
		Help:    "Time to scan one component (all its files or layers), by scanner and type, for scans that finished or failed.",
		Buckets: prometheus.ExponentialBuckets(0.1, 2, 15), // 0.1s to 27 minutes
	}, []string{"scanner", "type"})
	scanFiles = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "entrepot_scan_files_total",
		Help: "Files and Docker layers checked by file scanners (MetaDefender, ClamAV), by scanner and source: scanned (sent to the scanner) or cached (an earlier verdict for the same content reused).",
	}, []string{"scanner", "source"})
	scanSignatures = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "entrepot_scan_signatures_timestamp_seconds",
		Help: "When the signatures a scanner used for its last scan or test in this process were published, as a Unix time (ClamAV). Alert on time() minus this.",
	}, []string{"scanner"})
)

// Scan results, the result label of entrepot_scan_jobs_total.
const (
	resultClean       = "clean"
	resultFindings    = "findings"
	resultUnsupported = "unsupported"
	resultError       = "error"
)

// observeScan records a scan that finished (o set) or failed.
func observeScan(ls *loadedScanner, o *drivers.Outcome, took time.Duration) {
	result := resultError
	if o != nil {
		result = resultClean
		if len(o.Findings) > 0 {
			result = resultFindings
		}
		for _, f := range o.Files {
			source := "scanned"
			if f.Cached {
				source = "cached"
			}
			scanFiles.WithLabelValues(ls.Name, source).Inc()
		}
		observeSignatures(ls.Name, o.DBTime)
	}
	scanJobs.WithLabelValues(ls.Name, ls.Type, result).Inc()
	scanDuration.WithLabelValues(ls.Name, ls.Type).Observe(took.Seconds())
}

// observeSignatures records when a scanner's signatures were published.
func observeSignatures(scanner string, published time.Time) {
	if !published.IsZero() {
		scanSignatures.WithLabelValues(scanner).Set(float64(published.Unix()))
	}
}
