package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/entrepotproj/entrepot/internal/api/apigen"
	"github.com/entrepotproj/entrepot/internal/httpx"
	"github.com/entrepotproj/entrepot/internal/store"
)

// ReleaseComponent releases a component's current content: scanning stops
// blocking its downloads until the release expires or the content changes.
func (s *Server) ReleaseComponent(w http.ResponseWriter, r *http.Request, id string) {
	if !s.requireAdmin(w, r) {
		return
	}
	var in apigen.ComponentReleaseInput
	if !decode(w, r, &in) {
		return
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		s.writeErr(w, errBad("reason is required"))
		return
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.After(time.Now()) {
		s.writeErr(w, errBad("expiresAt must be in the future"))
		return
	}
	out, err := s.Scan.ReleaseComponent(r.Context(), id, reason, in.ExpiresAt, principal(r).Name)
	if err != nil {
		s.writeErr(w, notFoundIfInvalid(err))
		return
	}
	res := releaseToAPI(out)
	s.audit(r, "component.release", releaseRef(out), res)
	httpx.WriteJSON(w, http.StatusOK, res)
}

// RevokeComponentRelease deletes a component's release.
func (s *Server) RevokeComponentRelease(w http.ResponseWriter, r *http.Request, id string) {
	if !s.requireAdmin(w, r) {
		return
	}
	out, err := s.Scan.RevokeRelease(r.Context(), id)
	if err != nil {
		s.writeErr(w, notFoundIfInvalid(err))
		return
	}
	s.audit(r, "component.release.revoke", releaseRef(out), releaseToAPI(out))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) ListComponentReleases(w http.ResponseWriter, r *http.Request, params apigen.ListComponentReleasesParams) {
	if !s.requireAdmin(w, r) {
		return
	}
	limit := deref(params.Limit)
	if limit <= 0 {
		limit = 500
	}
	xs, err := s.Store.ListComponentReleases(r.Context(), limit)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	out := make([]apigen.ComponentRelease, 0, len(xs))
	for _, x := range xs {
		out = append(out, releaseToAPI(x))
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// componentRelease returns a component's release, or nil without one.
func (s *Server) componentRelease(r *http.Request, componentID string) (*apigen.ComponentRelease, error) {
	x, err := s.Store.GetComponentRelease(r.Context(), componentID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := releaseToAPI(x)
	return &out, nil
}

func releaseToAPI(x *store.ComponentRelease) apigen.ComponentRelease {
	return apigen.ComponentRelease{ComponentId: x.ComponentID, Repository: x.Repository, Format: x.Format,
		Name: x.Name, Version: x.Version, Reason: x.Reason, ExpiresAt: x.ExpiresAt, CreatedBy: x.CreatedBy,
		CreatedAt: x.CreatedAt, ContentChanged: x.ContentChanged, Active: x.Active}
}

// releaseRef names a released component in the audit log.
func releaseRef(x *store.ComponentRelease) string {
	ref := x.Repository + "/" + x.Name
	switch {
	case x.Version == "":
	case x.Format == "docker":
		ref += ":" + x.Version
	default:
		ref += "@" + x.Version
	}
	return ref
}
