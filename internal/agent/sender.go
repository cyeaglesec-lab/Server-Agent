// Package agent is the daemon behind `darkeagle agent`: collectors read the host, the
// sender ships events to the Dark Eagle ingest API (docs/host-protocol.md).
package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	cryptorand "crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Event is one ingest event. Collectors set only the whitelisted fields of docs/host-event-schema.json.
type Event map[string]any

func newEvent(typ string, ts time.Time, fields Event) Event {
	fields["id"] = uuid4()
	fields["type"] = typ
	fields["ts"] = ts.UTC().Format("2006-01-02T15:04:05.000Z")
	return fields
}

func uuid4() string {
	var b [16]byte
	_, _ = cryptorand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// SenderConfig holds what the sender needs. Zero values get the protocol defaults.
type SenderConfig struct {
	URL, Key, Service, Environment, Version string
	Host                                    map[string]string // name, os
	QueueSize                               int               // default 10000
	BatchSize                               int               // default 100
	Interval                                time.Duration     // default 5s
	Timeout                                 time.Duration     // default 5s
	Backoff                                 time.Duration     // base step, default 500ms
	Logf                                    func(format string, a ...any)
}

type Stats struct {
	Sent, Dropped, Batches uint64
	LastOK                 time.Time
	LastError              string
	Quiet                  bool // key rejected: sender stopped
}

type Sender struct {
	cfg     SenderConfig
	q       chan Event
	dropped atomic.Uint64 // not yet reported to the server
	mu      sync.Mutex
	stats   Stats
	logged  map[string]time.Time
	http    *http.Client
	flush   chan chan struct{}
	kick    chan struct{} // the queue holds a full batch: send now
}

func NewSender(c SenderConfig) *Sender {
	if c.QueueSize == 0 {
		c.QueueSize = 10000
	}
	if c.BatchSize == 0 {
		c.BatchSize = 100
	}
	if c.Interval == 0 {
		c.Interval = 5 * time.Second
	}
	if c.Timeout == 0 {
		c.Timeout = 5 * time.Second
	}
	if c.Backoff == 0 {
		c.Backoff = 500 * time.Millisecond
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
	return &Sender{cfg: c, q: make(chan Event, c.QueueSize), logged: map[string]time.Time{},
		http: &http.Client{Timeout: c.Timeout}, flush: make(chan chan struct{}), kick: make(chan struct{}, 1)}
}

// Emit never blocks: when the queue is full the event is dropped and counted.
func (s *Sender) Emit(e Event) {
	select {
	case s.q <- e:
		if len(s.q) >= s.cfg.BatchSize {
			select {
			case s.kick <- struct{}{}:
			default:
			}
		}
	default:
		s.dropped.Add(1)
	}
}

func (s *Sender) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	st.Dropped += s.dropped.Load()
	return st
}

// Run sends batches until ctx ends, then flushes what is queued (up to 2 s).
func (s *Sender) Run(ctx context.Context) {
	tick := time.NewTicker(s.cfg.Interval)
	defer tick.Stop()
	pause := time.Duration(0) // grows while the API is down
	for {
		need := 1
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			s.drain(fctx, 1)
			cancel()
			return
		case <-tick.C:
		case <-s.kick:
			need = s.cfg.BatchSize
		case done := <-s.flush:
			s.drain(ctx, 1)
			close(done)
			continue
		}
		if s.Stats().Quiet {
			continue
		}
		if pause > 0 {
			select {
			case <-ctx.Done():
				continue
			case <-time.After(pause):
			}
		}
		if ok := s.drain(ctx, need); ok {
			pause = 0
		} else if pause = max(pause*2, 5*time.Second); pause > 5*time.Minute {
			pause = 5 * time.Minute
		}
	}
}

// Flush sends everything queued now and waits (used by tests and by shutdown paths).
func (s *Sender) Flush() {
	done := make(chan struct{})
	s.flush <- done
	<-done
}

// drain sends batches while at least min events are queued. It reports false if a batch was abandoned.
func (s *Sender) drain(ctx context.Context, min int) bool {
	ok := true
	for len(s.q) >= min && len(s.q) > 0 && ctx.Err() == nil && !s.Stats().Quiet {
		n := min2(len(s.q), 500)
		batch := make([]Event, 0, n)
		for i := 0; i < n; i++ {
			select {
			case e := <-s.q:
				batch = append(batch, e)
			default:
			}
		}
		if len(batch) == 0 {
			break
		}
		if !s.send(ctx, batch) {
			ok = false
			break
		}
	}
	return ok
}

func min2(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// send tries one batch up to 5 times following docs/ingest-protocol.md. The event ids never change on retry.
func (s *Sender) send(ctx context.Context, batch []Event) bool {
	dropped := s.dropped.Swap(0)
	var lastErr string
	tries, waits := 0, 0
	for tries < 5 && ctx.Err() == nil {
		status, retryAfter, err := s.post(ctx, batch, dropped)
		backoff := true
		switch {
		case err != nil:
			lastErr = err.Error()
		case status/100 == 2:
			s.mu.Lock()
			s.stats.Sent += uint64(len(batch))
			s.stats.Batches++
			s.stats.LastOK, s.stats.LastError = time.Now(), ""
			s.mu.Unlock()
			return true
		case status == 401:
			s.mu.Lock()
			s.stats.Quiet, s.stats.LastError = true, "the API key was rejected (401); the agent stopped sending"
			s.stats.Dropped += uint64(len(batch)) + dropped
			s.mu.Unlock()
			s.logOnce("401", "the API key was rejected (401). Fix it in /etc/darkeagle/agent.env and restart the service. Sending stopped.")
			return true
		case status == 429:
			lastErr = "rate limited (429)"
			if waits++; waits >= 5 {
				tries = 5
			}
			sleep(ctx, retryAfter) // the same batch is retried; this does not use up a try
			backoff = false
		case status == 408 || status >= 500:
			lastErr = "server error " + strconv.Itoa(status)
		default: // 413, 422, other 4xx: rejected, do not retry
			s.mu.Lock()
			s.stats.Dropped += uint64(len(batch)) + dropped
			s.stats.LastError = "batch rejected with status " + strconv.Itoa(status)
			s.mu.Unlock()
			s.logOnce("rej", fmt.Sprintf("a batch of %d events was rejected with status %d and dropped", len(batch), status))
			return true
		}
		if backoff {
			step := s.cfg.Backoff << tries // 0.5 s, 1 s, 2 s, 4 s, each 50-100 %
			tries++
			if tries < 5 {
				sleep(ctx, time.Duration(float64(step)*(0.5+rand.Float64()/2)))
			}
		}
	}
	// gave up: count the batch as dropped and report it with the next batch
	s.dropped.Add(uint64(len(batch)) + dropped)
	s.mu.Lock()
	s.stats.LastError = lastErr
	s.mu.Unlock()
	s.logOnce("net", "cannot reach Dark Eagle ("+lastErr+"); will keep trying with a growing pause")
	return false
}

func sleep(ctx context.Context, d time.Duration) bool {
	if d > 60*time.Second {
		d = 60 * time.Second
	}
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func (s *Sender) post(ctx context.Context, batch []Event, dropped uint64) (int, time.Duration, error) {
	body := map[string]any{
		"sdk":    map[string]string{"name": "darkeagle-agent", "version": s.cfg.Version, "language": "go", "runtime": runtimeLabel()},
		"sentAt": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), "dropped": dropped, "events": batch,
	}
	if s.cfg.Service != "" {
		body["service"] = s.cfg.Service
	}
	if s.cfg.Environment != "" {
		body["environment"] = s.cfg.Environment
	}
	if len(s.cfg.Host) > 0 {
		body["host"] = s.cfg.Host
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, 0, err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(s.cfg.URL, "/")+"/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+s.cfg.Key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "darkeagle-agent/"+s.cfg.Version)
	if len(raw) >= 1024 {
		var z bytes.Buffer
		zw := gzip.NewWriter(&z)
		zw.Write(raw)
		zw.Close()
		raw = z.Bytes()
		req.Header.Set("Content-Encoding", "gzip")
	}
	req.Body = io.NopCloser(bytes.NewReader(raw))
	req.ContentLength = int64(len(raw))
	resp, err := s.http.Do(req)
	if err != nil {
		return 0, 0, scrub(err, s.cfg.Key)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	return resp.StatusCode, parseRetryAfter(resp.Header.Get("Retry-After")), nil
}

func parseRetryAfter(v string) time.Duration {
	if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(0, time.Until(t))
	}
	return 5 * time.Second
}

// scrub makes sure an error text can never contain the key.
func scrub(err error, key string) error {
	if key != "" && strings.Contains(err.Error(), key) {
		return fmt.Errorf("%s", strings.ReplaceAll(err.Error(), key, "de_***"))
	}
	return err
}

// logOnce logs a message at most once every 10 minutes.
func (s *Sender) logOnce(k, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.logged[k]; ok && time.Since(t) < 10*time.Minute {
		return
	}
	s.logged[k] = time.Now()
	s.cfg.Logf("%s", msg)
}

// SendOne sends a single event synchronously, without queueing: used by test-event and by install.
// It returns the HTTP status (0 on a network error).
func SendOne(ctx context.Context, c SenderConfig, e Event) (int, error) {
	s := NewSender(c)
	st, _, err := s.post(ctx, []Event{e}, 0)
	return st, err
}
