package scan

import (
	"context"
	"time"

	"github.com/entrepotproj/entrepot/internal/repo"
	"github.com/entrepotproj/entrepot/internal/store"
)

// isFileScanner reports whether scanners of type t read the files of a
// component (rather than look its name and version up).
func isFileScanner(t string) bool {
	return t == TypeMetaDefender || t == TypeClamAV
}

// scannerIndex is a short-lived snapshot of the configured scanners.
type scannerIndex struct {
	byName  map[string]*store.Scanner
	expires time.Time
}

// scanners returns the configured scanners by name, cached for a few
// seconds (verdicts and upload hooks consult it on every call).
func (s *Service) scanners(ctx context.Context) (map[string]*store.Scanner, error) {
	s.mu.Lock()
	idx := s.scannerIdx
	s.mu.Unlock()
	if idx != nil && time.Now().Before(idx.expires) {
		return idx.byName, nil
	}
	list, err := s.Store.ListScanners(ctx)
	if err != nil {
		return nil, err
	}
	idx = &scannerIndex{byName: make(map[string]*store.Scanner, len(list)), expires: time.Now().Add(5 * time.Second)}
	for _, sc := range list {
		idx.byName[sc.Name] = sc
	}
	s.mu.Lock()
	s.scannerIdx = idx
	s.mu.Unlock()
	return idx.byName, nil
}

// ForgetScanners drops the cached scanner snapshot (after scanner changes).
func (s *Service) ForgetScanners() {
	s.mu.Lock()
	s.scannerIdx = nil
	s.mu.Unlock()
}

// scanRoles is a repository's enabled scanners split by whether downloads
// wait for them.
type scanRoles struct {
	// configured are the enabled scanners configured on the repository.
	configured map[string]bool
	// blocking are the configured scanners downloads wait for (not
	// background scanners).
	blocking map[string]bool
	// strict: with blockOnError, a file scanner or a background scanner
	// configured, a component is pending until every blocking scanner has
	// scanned its current content, and new or changed files make it pending
	// again. Other repositories keep the original rules (the first completed
	// scan decides).
	strict bool
}

// roles reports the scanner roles of a repository's scan settings.
func (s *Service) roles(ctx context.Context, sc *repo.ScanConfig) (scanRoles, error) {
	if !sc.Enabled() {
		return scanRoles{}, nil
	}
	all, err := s.scanners(ctx)
	if err != nil {
		return scanRoles{}, err
	}
	r := scanRoles{configured: map[string]bool{}, blocking: map[string]bool{}, strict: sc.BlockOnError}
	for _, name := range sc.Scanners {
		x := all[name]
		if x == nil || !x.Enabled {
			continue
		}
		r.configured[name] = true
		if isFileScanner(x.Type) {
			r.strict = true
		}
		if sc.IsBackground(name) {
			// A background scanner that finishes first must not release
			// content before the blocking ones have scanned it.
			r.strict = true
		} else {
			r.blocking[name] = true
		}
	}
	return r, nil
}

// strictConfig reports the enabled scanners configured on a repository and
// whether its verdicts are strict (see scanRoles).
func (s *Service) strictConfig(ctx context.Context, sc *repo.ScanConfig) (configured map[string]bool, strict bool, err error) {
	r, err := s.roles(ctx, sc)
	return r.configured, r.strict, err
}
