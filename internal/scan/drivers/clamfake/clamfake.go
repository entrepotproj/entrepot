// Package clamfake is a fake clamav-rest service
// (github.com/ajilach/clamav-rest v0.6) for tests. It answers like the real
// one: GET /version, and POST /v2/scan with one JSON verdict per uploaded
// file and the "most severe" HTTP status (200 clean, 406 found, 413 size
// limit, 400 error).
//
// The verdict for a file is chosen by markers in its content (gzip content
// is unpacked first, as clamd does), so tests never need real malware:
//
//	X-CLAMFAKE-MALWARE    FOUND Win.Test.EICAR_HDB-1
//	the EICAR test file   FOUND Eicar-Test-Signature (as clamd 1.4 names it)
//	X-CLAMFAKE-PUA        FOUND PUA.Win.Packer.Generic
//	X-CLAMFAKE-HEURISTIC  FOUND Heuristics.Phishing.Email.SpoofedDomain
//	X-CLAMFAKE-LIMITS     FOUND Heuristics.Limits.Exceeded.MaxFileSize
//	X-CLAMFAKE-ERROR      ERROR (clamd could not scan it)
//
// Anything else is OK. Files larger than MaxFileSize get the size-limit
// answer, sent before the rest of the upload is read, as clamd closes the
// stream.
package clamfake

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
)

// Scan records one scanned file.
type Scan struct {
	FileName string
	Size     int64
	Status   string
}

// Server is a fake clamav-rest service.
type Server struct {
	*httptest.Server

	mu sync.Mutex
	// Engine, Signature and SignatureDate are reported by /version.
	Engine, Signature, SignatureDate string
	// MaxFileSize is MAX_FILE_SIZE (0: no limit).
	MaxFileSize int64
	// Down makes clamd unreachable: /version answers an error object and
	// scans fail.
	Down  bool
	scans []Scan
}

// New starts a fake service.
func New() *Server {
	s := &Server{Engine: "1.4.3", Signature: "27510", SignatureDate: "Wed Dec  2 08:21:04 2026"}
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	return s
}

// Do runs fn with the server locked, to change its settings.
func (s *Server) Do(fn func(s *Server)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s)
}

// Scans returns the files scanned so far.
func (s *Server) Scans() []Scan {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Scan(nil), s.scans...)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/version":
		s.version(w)
	case r.Method == http.MethodPost && r.URL.Path == "/v2/scan":
		s.scan(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) version(w http.ResponseWriter) {
	s.mu.Lock()
	down, eng, sig, date := s.Down, s.Engine, s.Signature, s.SignatureDate
	s.mu.Unlock()
	if down {
		// clamav-rest marshals the dial error, which has no exported
		// fields.
		fmt.Fprint(w, "{}")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	fmt.Fprintf(w, `{ "Clamav": "%s", "Signature": "%s" , "Signature_date": "%s" }`, eng, sig, date)
}

type verdict struct {
	Status      string `json:"Status"`
	Description string `json:"Description"`
	FileName    string `json:"FileName,omitempty"`
	httpStatus  int
}

func (s *Server) scan(w http.ResponseWriter, r *http.Request) {
	mr, err := r.MultipartReader()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	down, limit := s.Down, s.MaxFileSize
	s.mu.Unlock()
	var out []verdict
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if part.FileName() == "" {
			out = append(out, verdict{Status: "ERROR", Description: "MimePart FileName missing", httpStatus: 422})
			continue
		}
		var buf bytes.Buffer
		max := int64(1 << 40)
		if limit > 0 {
			max = limit
		}
		n, _ := io.Copy(&buf, io.LimitReader(part, max+1))
		v := verdict{FileName: part.FileName()}
		switch {
		case down:
			v.Status, v.Description, v.httpStatus = "ERROR", "dial tcp 127.0.0.1:3310: connect: connection refused", 400
		case limit > 0 && n > limit:
			// clamd closes the stream; the rest of the upload is not read.
			v.Status, v.Description, v.httpStatus = "PARSE ERROR", "File size limit exceeded", 413
			s.record(part.FileName(), n, v.Status)
			out = append(out, v)
			s.respond(w, out)
			return
		default:
			v.Status, v.Description, v.httpStatus = classify(buf.Bytes())
		}
		s.record(part.FileName(), n, v.Status)
		out = append(out, v)
	}
	s.respond(w, out)
}

func (s *Server) record(name string, n int64, status string) {
	s.mu.Lock()
	s.scans = append(s.scans, Scan{FileName: name, Size: n, Status: status})
	s.mu.Unlock()
}

// respond writes the verdicts with clamav-rest's choice of status: 406 if
// anything was found, otherwise the last error status, otherwise 200.
func (s *Server) respond(w http.ResponseWriter, out []verdict) {
	code := http.StatusOK
	for _, v := range out {
		if v.httpStatus == http.StatusNotAcceptable {
			code = v.httpStatus
			break
		}
		if v.httpStatus != http.StatusOK {
			code = v.httpStatus
		}
	}
	if out == nil {
		out = []verdict{}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(out)
}

func classify(b []byte) (status, description string, code int) {
	if bytes.HasPrefix(b, []byte{0x1f, 0x8b}) {
		if zr, err := gzip.NewReader(bytes.NewReader(b)); err == nil {
			if u, err := io.ReadAll(io.LimitReader(zr, 64<<20)); err == nil {
				b = append(append([]byte(nil), b...), u...)
			}
		}
	}
	has := func(m string) bool { return bytes.Contains(b, []byte(m)) }
	switch {
	case has("X-CLAMFAKE-ERROR"):
		return "ERROR", "Can't allocate memory ERROR", 400
	case has("X-CLAMFAKE-MALWARE"):
		return "FOUND", "Win.Test.EICAR_HDB-1", 406
	case has(strings.Join([]string{"EICAR-STANDARD", "ANTIVIRUS-TEST-FILE"}, "-")):
		return "FOUND", "Eicar-Test-Signature", 406
	case has("X-CLAMFAKE-PUA"):
		return "FOUND", "PUA.Win.Packer.Generic", 406
	case has("X-CLAMFAKE-HEURISTIC"):
		return "FOUND", "Heuristics.Phishing.Email.SpoofedDomain", 406
	case has("X-CLAMFAKE-LIMITS"):
		return "FOUND", "Heuristics.Limits.Exceeded.MaxFileSize", 406
	}
	return "OK", "", 200
}
