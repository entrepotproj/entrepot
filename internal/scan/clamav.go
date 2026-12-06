package scan

import (
	"errors"

	"github.com/entrepotproj/entrepot/internal/scan/drivers"
)

// clamAV builds the driver of a ClamAV scanner.
func (s *Service) clamAV(ls *loadedScanner) (*drivers.ClamAV, error) {
	c := ls.Cfg.ClamAV
	if c == nil || c.URL == "" {
		return nil, errors.New("clamav.url is not set")
	}
	hc, err := s.fileHTTP(c.CACertificate)
	if err != nil {
		return nil, err
	}
	return &drivers.ClamAV{URL: c.URL, Concurrency: c.Parallel(), MaxFileSize: c.MaxFileSize(),
		MaxSignatureAge: c.MaxSignatureAge(), Client: hc}, nil
}

// fileDriver builds the driver of a file scanner (MetaDefender or ClamAV).
func (s *Service) fileDriver(ls *loadedScanner) (drivers.Driver, error) {
	if ls.Type == TypeClamAV {
		return s.clamAV(ls)
	}
	return s.metaDefender(ls)
}
