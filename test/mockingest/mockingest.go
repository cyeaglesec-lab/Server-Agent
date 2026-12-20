// Package mockingest is a local stand-in for POST /v1/events used by the agent tests.
// It follows docs/ingest-protocol.md (auth, gzip, 413/422, idempotent ids, `dropped`) and validates
// every batch against docs/host-event-schema.json, recording what does not match.
package mockingest

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

type Server struct {
	*httptest.Server
	Key string

	mu      sync.Mutex
	seen    map[string]bool
	events  []map[string]any
	batches []Batch
	errs    []string
	script  []int // statuses to answer before behaving normally (e.g. 503, 503, 429)
	retry   string
	sch     *jsonschema.Schema
	Hits    int
}

type Batch struct {
	Service string
	Host    map[string]any
	Dropped int
	N       int
	Gzip    bool
	UA      string
}

func schemaPath() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(f), "..", "..", "docs", "host-event-schema.json")
}

// New starts a server that accepts the given key.
func New(key string) *Server {
	sch, err := jsonschema.NewCompiler().Compile(schemaPath())
	if err != nil {
		panic(err)
	}
	s := &Server{Key: key, seen: map[string]bool{}, sch: sch}
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	return s
}

// Script makes the next requests answer with these statuses first (Retry-After: retryAfter for 429).
func (s *Server) Script(retryAfter string, statuses ...int) {
	s.mu.Lock()
	s.script, s.retry = statuses, retryAfter
	s.mu.Unlock()
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Hits++
	reply := func(code int, body string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		io.WriteString(w, body)
	}
	if r.URL.Path != "/v1/events" || r.Method != http.MethodPost {
		reply(404, `{"error":"not found"}`)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+s.Key {
		reply(401, `{"error":"invalid api key"}`)
		return
	}
	if len(s.script) > 0 {
		code := s.script[0]
		s.script = s.script[1:]
		if code == 429 {
			w.Header().Set("Retry-After", s.retry)
		}
		reply(code, `{"error":"scripted"}`)
		return
	}
	var rd io.Reader = r.Body
	gz := r.Header.Get("Content-Encoding") == "gzip"
	if gz {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			reply(422, `{"error":"bad gzip"}`)
			return
		}
		rd = zr
	}
	raw, _ := io.ReadAll(io.LimitReader(rd, 1<<20+1))
	if len(raw) > 1<<20 {
		reply(413, `{"error":"too large"}`)
		return
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		reply(422, `{"error":"not json"}`)
		return
	}
	inst, _ := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err := s.sch.Validate(inst); err != nil {
		s.errs = append(s.errs, err.Error())
		reply(422, `{"error":"does not match host-event-schema.json"}`)
		return
	}
	evs, _ := body["events"].([]any)
	b := Batch{N: len(evs), Gzip: gz, UA: r.UserAgent()}
	b.Service, _ = body["service"].(string)
	b.Host, _ = body["host"].(map[string]any)
	if d, ok := body["dropped"].(float64); ok {
		b.Dropped = int(d)
	}
	s.batches = append(s.batches, b)
	for _, e := range evs {
		m := e.(map[string]any)
		id := m["id"].(string)
		if s.seen[id] {
			continue // duplicate counts as accepted, stored once
		}
		s.seen[id] = true
		s.events = append(s.events, m)
	}
	reply(202, `{"accepted":`+itoa(len(evs))+`,"ignored":0}`)
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func (s *Server) Events() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]map[string]any(nil), s.events...)
}

// OfType returns the stored events with this type.
func (s *Server) OfType(t string) []map[string]any {
	var out []map[string]any
	for _, e := range s.Events() {
		if e["type"] == t {
			out = append(out, e)
		}
	}
	return out
}

func (s *Server) Batches() []Batch {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Batch(nil), s.batches...)
}

// Errors lists schema violations; a passing test expects none.
func (s *Server) Errors() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.errs...)
}
