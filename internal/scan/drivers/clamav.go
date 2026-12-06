package drivers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/singleflight"
)

// ClamAV scans the files of a target with ClamAV through the clamav-rest
// HTTP service (github.com/ajilach/clamav-rest, image ajilaag/clamav-rest).
// Every file is posted on its own to /v2/scan and streamed to clamd, so each
// Docker layer is scanned and reported separately.
//
// The service has no hash lookup, so verdicts are cached in-process by
// content hash and signature version: a layer shared by many images is sent
// once per signature update. Anything the service does not answer clearly
// (errors, size limits, unexpected responses) is an error, so the job is
// retried and, with blockOnError, downloads stay blocked.
type ClamAV struct {
	// URL of the clamav-rest service, e.g. http://clamav:9000.
	URL string
	// Concurrency bounds the files scanned at once (default 2).
	Concurrency int
	// MaxFileSize refuses larger files without sending them (0: no
	// limit); set it to the service's MAX_FILE_SIZE.
	MaxFileSize int64
	// MaxSignatureAge fails scans and checks while the signatures are
	// older than this (0: no limit), so a service whose updates stopped
	// can't keep passing files.
	MaxSignatureAge time.Duration
	// Client sends the requests; it must not set a total timeout (uploads
	// of large files are bounded by the context).
	Client *http.Client
}

// ClamAV verdict statuses returned by clamav-rest.
const (
	clamOK    = "OK"
	clamFound = "FOUND"
)

// clamVerdict is clamav-rest's answer for one file.
type clamVerdict struct {
	Status      string `json:"Status"`
	Description string `json:"Description"`
	FileName    string `json:"FileName"`
}

// ClamVersion is clamav-rest's /version answer.
type ClamVersion struct {
	Engine        string `json:"Clamav"`
	Signature     string `json:"Signature"`
	SignatureDate string `json:"Signature_date"`
}

// ErrClamAVTooLarge reports a file larger than the service accepts.
var ErrClamAVTooLarge = errors.New("larger than the ClamAV size limit")

// ErrClamAVSignaturesTooOld reports signatures older than MaxSignatureAge.
var ErrClamAVSignaturesTooOld = errors.New("clamav: signatures out of date")

// clamFlight collapses concurrent scans of the same content (two jobs
// scanning components that share a file, Docker layers shared by tags).
var clamFlight singleflight.Group

// clamCache remembers verdicts by service, content hash and signature
// version.
var clamCache = newVerdictCache(20000, 24*time.Hour)

func (c *ClamAV) base() string { return strings.TrimRight(c.URL, "/") }

func (c *ClamAV) client() *http.Client {
	if c.Client != nil {
		return c.Client
	}
	return http.DefaultClient
}

// Scan scans every file of a KindFiles target.
func (c *ClamAV) Scan(ctx context.Context, t Target) (*Outcome, error) {
	if t.Kind != KindFiles {
		return nil, fmt.Errorf("clamav cannot scan %s targets", t.Kind)
	}
	if c.URL == "" {
		return nil, errors.New("clamav.url is not set")
	}
	v, err := c.version(ctx)
	if err != nil {
		return nil, err
	}
	if err := c.checkSignatures(v); err != nil {
		return nil, err
	}
	out := &Outcome{Status: StatusOK, Files: make([]FileResult, len(t.Files)),
		ScannerVersion: "ClamAV " + v.Engine, DBVersion: v.db()}
	out.DBTime, _ = v.SignatureTime()
	findings := make([][]Finding, len(t.Files))
	g, gctx := errgroup.WithContext(ctx)
	n := c.Concurrency
	if n <= 0 {
		n = 2
	}
	g.SetLimit(min(n, MaxConcurrency))
	for i := range t.Files {
		f := t.Files[i]
		g.Go(func() error {
			vd, cached, err := c.verdict(gctx, f, v.Signature)
			if err != nil {
				return err
			}
			findings[i] = clamFindings(vd, f)
			res := vd.Status
			if vd.Status == clamFound {
				res = vd.Description
			}
			out.Files[i] = FileResult{Name: firstNonEmpty(f.Label, f.Name), SHA256: strings.ToLower(f.SHA256),
				Result: res, Cached: cached}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	for i := range findings {
		out.Findings = append(out.Findings, findings[i]...)
	}
	out.Findings = Dedupe(out.Findings)
	return out, nil
}

// verdict returns the verdict for one file: cached for this content and
// signature version, shared with a concurrent scan of the same content, or
// scanned now.
func (c *ClamAV) verdict(ctx context.Context, f File, signature string) (clamVerdict, bool, error) {
	sha := strings.ToLower(f.SHA256)
	if sha == "" {
		vd, err := c.scanFile(ctx, f)
		return vd, false, err
	}
	key := c.base() + "\x00" + sha + "\x00" + signature
	if vd, ok := clamCache.get(key); ok {
		return vd, true, nil
	}
	ch := clamFlight.DoChan(key, func() (any, error) {
		vd, err := c.scanFile(ctx, f)
		if err == nil && signature != "" {
			clamCache.put(key, vd)
		}
		return vd, err
	})
	var r singleflight.Result
	select {
	case r = <-ch:
	case <-ctx.Done():
		return clamVerdict{}, false, fmt.Errorf("clamav did not finish scanning %s: %w", fileName(f), ctx.Err())
	}
	if r.Err != nil {
		// A shared scan run for another job may have ended with that job's
		// context; scan again under our own.
		if ctx.Err() == nil && (errors.Is(r.Err, context.Canceled) || errors.Is(r.Err, context.DeadlineExceeded)) {
			vd, err := c.scanFile(ctx, f)
			return vd, false, err
		}
		return clamVerdict{}, false, r.Err
	}
	return r.Val.(clamVerdict), r.Shared, nil
}

// scanFile posts one file to /v2/scan, streamed as multipart/form-data, and
// checks that what was sent is the expected content.
func (c *ClamAV) scanFile(ctx context.Context, f File) (clamVerdict, error) {
	if c.MaxFileSize > 0 && f.Size > c.MaxFileSize {
		return clamVerdict{}, fmt.Errorf("clamav: %s is %d bytes, %w (clamav.maxFileSizeMb)", fileName(f), f.Size, ErrClamAVTooLarge)
	}
	rc, err := f.Open(ctx)
	if err != nil {
		return clamVerdict{}, err
	}
	defer rc.Close()
	hr := &hashingReader{r: rc, h: sha256.New()}
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		part, err := mw.CreateFormFile("file", uploadName(f))
		if err == nil {
			_, err = io.Copy(part, hr)
		}
		if err == nil {
			err = mw.Close()
		}
		pw.CloseWithError(err)
	}()
	defer pr.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base()+"/v2/scan", pr)
	if err != nil {
		return clamVerdict{}, err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Accept", "application/json")
	resp, err := c.client().Do(req)
	if err != nil {
		if ctx.Err() == nil && f.Size > 25<<20 {
			// clamd closes the stream when a file exceeds its limit, which
			// can surface as a reset rather than a 413.
			return clamVerdict{}, fmt.Errorf("clamav: sending %s (%d bytes) failed: %w; if the service's MAX_FILE_SIZE is smaller, raise it or set clamav.maxFileSizeMb",
				fileName(f), f.Size, err)
		}
		return clamVerdict{}, fmt.Errorf("clamav: sending %s: %w", fileName(f), err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusRequestEntityTooLarge {
		return clamVerdict{}, fmt.Errorf("clamav: %s (%d bytes) is %w: raise the service's MAX_FILE_SIZE (clamd StreamMaxLength), at most 2000M",
			fileName(f), f.Size, ErrClamAVTooLarge)
	}
	// clamav-rest answers a JSON array of verdicts with 200 (clean), 406
	// (found) or an error status (400, 412, 422, 501).
	var vds []clamVerdict
	if err := json.Unmarshal(body, &vds); err != nil || len(vds) != 1 {
		return clamVerdict{}, fmt.Errorf("clamav: unexpected answer for %s (HTTP %d): %s", fileName(f), resp.StatusCode, clip(body))
	}
	vd := vds[0]
	switch {
	case vd.Status == clamOK && resp.StatusCode == http.StatusOK:
	case vd.Status == clamFound && resp.StatusCode == http.StatusNotAcceptable && strings.TrimSpace(vd.Description) != "":
		vd.Description = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(vd.Description), "FOUND"))
	default:
		return clamVerdict{}, fmt.Errorf("clamav: could not scan %s: %s %s", fileName(f), vd.Status, vd.Description)
	}
	if hr.n != f.Size && f.Size > 0 {
		return clamVerdict{}, fmt.Errorf("clamav: sent %d bytes of %s, expected %d", hr.n, fileName(f), f.Size)
	}
	if sum := hex.EncodeToString(hr.h.Sum(nil)); f.SHA256 != "" && !strings.EqualFold(sum, f.SHA256) {
		return clamVerdict{}, fmt.Errorf("clamav: the content of %s changed while it was scanned", fileName(f))
	}
	return vd, nil
}

// clamFindings turns a verdict into findings. Signature families map to
// threat kinds: PUA.* (potentially unwanted, high), Heuristics.Limits.* and
// Heuristics.Encrypted.* (the file could not be fully scanned: a policy
// finding), other Heuristics.* (suspicious), anything else malware.
func clamFindings(vd clamVerdict, f File) []Finding {
	if vd.Status != clamFound {
		return nil
	}
	sig := vd.Description
	prefix, severity := ThreatMalware, "critical"
	switch {
	case strings.HasPrefix(sig, "PUA."):
		prefix, severity = ThreatPUA, "high"
	case strings.HasPrefix(sig, "Heuristics.Limits."), strings.HasPrefix(sig, "Heuristics.Encrypted"):
		prefix = ThreatBlocked
	case strings.HasPrefix(sig, "Heuristics."), strings.HasPrefix(sig, "Heuristic."):
		prefix = ThreatSuspicious
	}
	return []Finding{{VulnID: truncate(prefix+sig, 200), Severity: severity,
		Package: truncate(firstNonEmpty(f.Label, f.Name), 500), InstalledVersion: short(f.SHA256),
		Title: "ClamAV signature " + sig}}
}

// version reads the engine and signature versions.
func (c *ClamAV) version(ctx context.Context) (*ClamVersion, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base()+"/version", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("clamav: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("clamav: GET /version: HTTP %d: %s", resp.StatusCode, clip(body))
	}
	var v ClamVersion
	if err := json.Unmarshal(body, &v); err != nil || v.Engine == "" {
		// clamav-rest answers an error object when clamd is unreachable.
		return nil, fmt.Errorf("clamav: GET /version: clamd is not ready: %s", clip(body))
	}
	return &v, nil
}

// signatureTimeLayout is clamd's signature date (ctime format). clamd
// writes it in its own time zone: the Helm chart runs it in UTC, while the
// clamav-rest image defaults to Europe/Zurich (1 to 2 hours ahead).
const signatureTimeLayout = "Mon Jan 2 15:04:05 2006"

// SignatureTime is when the loaded signatures were published, read as
// UTC; ok is false when the service did not report a readable date.
func (v *ClamVersion) SignatureTime() (t time.Time, ok bool) {
	t, err := time.Parse(signatureTimeLayout, strings.Join(strings.Fields(v.SignatureDate), " "))
	return t, err == nil
}

// checkSignatures fails when the signatures are older than
// MaxSignatureAge, or their date can't be read while a limit is set.
func (c *ClamAV) checkSignatures(v *ClamVersion) error {
	if c.MaxSignatureAge <= 0 {
		return nil
	}
	t, ok := v.SignatureTime()
	if !ok {
		return fmt.Errorf("clamav: cannot read the signature date %q, so maxSignatureAgeHours can't be checked", v.SignatureDate)
	}
	if age := time.Since(t); age > c.MaxSignatureAge {
		return fmt.Errorf("%w: %s is %s old, more than maxSignatureAgeHours (%d); check that freshclam can update them (its log, network access or private mirror)",
			ErrClamAVSignaturesTooOld, v.db(), ageString(age), int(c.MaxSignatureAge/time.Hour))
	}
	return nil
}

// ageString formats a signature age for people: minutes, hours or days.
func ageString(d time.Duration) string {
	switch h := int(d / time.Hour); {
	case d < 0:
		return "0 minutes"
	case h >= 48:
		return fmt.Sprintf("%d days %d hours", h/24, h%24)
	case h >= 2:
		return fmt.Sprintf("%d hours", h)
	default:
		return fmt.Sprintf("%d minutes", int(d/time.Minute))
	}
}

func (v *ClamVersion) db() string {
	if v.Signature == "" {
		return ""
	}
	if d := strings.Join(strings.Fields(v.SignatureDate), " "); d != "" {
		return v.Signature + " (" + d + ")"
	}
	return v.Signature
}

// Version reports the ClamAV engine and signature versions.
func (c *ClamAV) Version(ctx context.Context) (string, string, error) {
	v, err := c.version(ctx)
	if err != nil {
		return "", "", err
	}
	return "ClamAV " + v.Engine, v.db(), nil
}

// ClamHealth is the result of a ClamAV connection check.
type ClamHealth struct {
	Version    string
	Signatures string
	// SignatureTime is when the signatures were published (zero when the
	// service did not report a readable date).
	SignatureTime time.Time
}

// Age describes the signatures' age, e.g. "5 hours old" ("" if unknown).
func (h *ClamHealth) Age() string {
	if h.SignatureTime.IsZero() {
		return ""
	}
	return ageString(time.Since(h.SignatureTime)) + " old"
}

// Check verifies that clamd answers through the service and detects the
// EICAR test file (so its signatures are loaded), that a harmless file is
// clean, and that the signatures are within MaxSignatureAge.
func (c *ClamAV) Check(ctx context.Context) (*ClamHealth, error) {
	v, err := c.version(ctx)
	if err != nil {
		return nil, err
	}
	h := &ClamHealth{Version: "ClamAV " + v.Engine, Signatures: v.db()}
	h.SignatureTime, _ = v.SignatureTime()
	if err := c.checkSignatures(v); err != nil {
		return h, err
	}
	clean := "Entrepot ClamAV connection check.\n"
	vd, err := c.scanFile(ctx, bytesFile("entrepot-check.txt", clean))
	if err != nil {
		return h, err
	}
	if vd.Status != clamOK {
		return h, fmt.Errorf("clamav: a harmless test file was reported as %s", vd.Description)
	}
	vd, err = c.scanFile(ctx, bytesFile("eicar.com", eicar()))
	if err != nil {
		return h, err
	}
	if vd.Status != clamFound {
		return h, errors.New("clamav: the EICAR test file was not detected; are the signatures loaded?")
	}
	return h, nil
}

// eicar is the EICAR anti-malware test file, assembled at runtime so
// this source never contains the signature.
func eicar() string {
	return strings.Join([]string{`X5O!P%@AP[4\PZX54(P^)7CC)7}$`, "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!", "$H+H*"}, "")
}

func bytesFile(name, content string) File {
	sum := sha256.Sum256([]byte(content))
	return File{Name: name, Size: int64(len(content)), SHA256: hex.EncodeToString(sum[:]),
		Open: func(context.Context) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(content)), nil }}
}

func fileName(f File) string { return firstNonEmpty(f.Label, f.Name) }

// uploadName is the multipart file name: the file's name without path
// separators or quotes (clamav-rest skips parts without one).
func uploadName(f File) string {
	n := f.Name
	if i := strings.LastIndexAny(n, `/\`); i >= 0 && i < len(n)-1 {
		n = n[i+1:]
	}
	n = strings.Map(func(r rune) rune {
		if r == '"' || r < 0x20 {
			return '_'
		}
		return r
	}, n)
	if n == "" {
		n = "file"
	}
	return n
}

func clip(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// verdictCache is a bounded in-memory cache of ClamAV verdicts.
type verdictCache struct {
	mu  sync.Mutex
	max int
	ttl time.Duration
	m   map[string]cachedVerdict
	now func() time.Time
}

type cachedVerdict struct {
	vd clamVerdict
	at time.Time
}

func newVerdictCache(max int, ttl time.Duration) *verdictCache {
	return &verdictCache{max: max, ttl: ttl, m: map[string]cachedVerdict{}, now: time.Now}
}

func (c *verdictCache) get(key string) (clamVerdict, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok || c.now().Sub(e.at) > c.ttl {
		return clamVerdict{}, false
	}
	return e.vd, true
}

func (c *verdictCache) put(key string, vd clamVerdict) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if len(c.m) >= c.max {
		for k, e := range c.m {
			if now.Sub(e.at) > c.ttl {
				delete(c.m, k)
			}
		}
		// Still full: drop a tenth, oldest not tracked (map order).
		for k := range c.m {
			if len(c.m) < c.max*9/10 {
				break
			}
			delete(c.m, k)
		}
	}
	c.m[key] = cachedVerdict{vd: vd, at: now}
}

// ResetClamAVCache forgets cached verdicts (tests).
func ResetClamAVCache() {
	clamCache.mu.Lock()
	defer clamCache.mu.Unlock()
	clamCache.m = map[string]cachedVerdict{}
}
