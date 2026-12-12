package api

import (
	"net/http"
	"sort"

	"github.com/entrepotproj/entrepot/internal/api/apigen"
	"github.com/entrepotproj/entrepot/internal/httpx"
)

// ListScanWorkers returns the running scan worker processes (admin only).
func (s *Server) ListScanWorkers(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	workers, err := s.Scan.LiveWorkers(r.Context())
	if err != nil {
		s.writeErr(w, err)
		return
	}
	out := make([]apigen.ScanWorker, 0, len(workers))
	for _, sw := range workers {
		item := apigen.ScanWorker{
			Id: sw.ID, Host: sw.Host, EntrepotVersion: sw.EntrepotVersion, Workers: sw.Workers,
			Scanners: []apigen.ScanWorkerScanner{}, StartedAt: sw.StartedAt, SeenAt: sw.SeenAt,
		}
		if sw.ScannerTypes != nil {
			types := make([]apigen.ScannerType, 0, len(sw.ScannerTypes))
			for _, t := range sw.ScannerTypes {
				types = append(types, apigen.ScannerType(t))
			}
			item.ScannerTypes = &types
		}
		for name, p := range sw.Scanners {
			item.Scanners = append(item.Scanners, apigen.ScanWorkerScanner{
				Name: name, Version: optStr(p.Version), DbVersion: optStr(p.DBVersion), Error: optStr(p.Error), ProbedAt: p.ProbedAt,
			})
		}
		sort.Slice(item.Scanners, func(i, j int) bool { return item.Scanners[i].Name < item.Scanners[j].Name })
		out = append(out, item)
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}
