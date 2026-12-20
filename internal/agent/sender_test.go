package agent

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"darkeagle/test/mockingest"
)

const testKey = "de_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v"

func testSender(srv *mockingest.Server, mod func(*SenderConfig)) (*Sender, context.CancelFunc, *sync.WaitGroup) {
	c := SenderConfig{URL: srv.URL, Key: testKey, Service: "web01", Version: "9.9.9", Host: map[string]string{"name": "web01"},
		Interval: 20 * time.Millisecond, Backoff: 5 * time.Millisecond}
	if mod != nil {
		mod(&c)
	}
	s := NewSender(c)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); s.Run(ctx) }()
	return s, cancel, &wg
}

func testEvent() Event { return newEvent("sdk.test", time.Now(), Event{}) }

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 1500; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestSenderDeliversWithHeadersAndHost(t *testing.T) {
	srv := mockingest.New(testKey)
	defer srv.Close()
	s, cancel, wg := testSender(srv, nil)
	s.Emit(testEvent())
	waitFor(t, "event", func() bool { return len(srv.Events()) == 1 })
	cancel()
	wg.Wait()
	b := srv.Batches()[0]
	if b.Service != "web01" || b.Host["name"] != "web01" || !strings.HasPrefix(b.UA, "darkeagle-agent/9.9.9") {
		t.Errorf("%+v", b)
	}
	if len(srv.Errors()) > 0 {
		t.Fatal(srv.Errors())
	}
}

func TestSenderRetriesSameIdsAndDedupes(t *testing.T) {
	srv := mockingest.New(testKey)
	defer srv.Close()
	srv.Script("0", 503, 429, 503)
	s, cancel, wg := testSender(srv, nil)
	s.Emit(testEvent())
	waitFor(t, "event", func() bool { return s.Stats().Sent == 1 })
	cancel()
	wg.Wait()
	if srv.Hits < 4 {
		t.Errorf("expected retries, hits=%d", srv.Hits)
	}
	if st := s.Stats(); st.Sent != 1 || st.Dropped != 0 {
		t.Errorf("%+v", st)
	}
}

func TestSenderGzipForBigBatches(t *testing.T) {
	srv := mockingest.New(testKey)
	defer srv.Close()
	s, cancel, wg := testSender(srv, func(c *SenderConfig) { c.Interval = time.Hour })
	for i := 0; i < 30; i++ {
		s.Emit(testEvent())
	}
	s.Flush()
	cancel()
	wg.Wait()
	if len(srv.Events()) != 30 || !srv.Batches()[0].Gzip {
		t.Fatalf("events=%d batches=%+v", len(srv.Events()), srv.Batches())
	}
}

func TestSenderCountsDroppedAndReportsThemNextBatch(t *testing.T) {
	srv := mockingest.New(testKey)
	defer srv.Close()
	s, cancel, wg := testSender(srv, func(c *SenderConfig) { c.QueueSize = 3; c.Interval = time.Hour })
	for i := 0; i < 8; i++ {
		s.Emit(testEvent())
	}
	if s.Stats().Dropped != 5 {
		t.Fatalf("dropped %d", s.Stats().Dropped)
	}
	s.Flush()
	cancel()
	wg.Wait()
	b := srv.Batches()
	if len(srv.Events()) != 3 || b[len(b)-1].Dropped != 5 {
		t.Fatalf("events=%d batches=%+v", len(srv.Events()), b)
	}
}

func TestSenderGoesQuietOn401(t *testing.T) {
	srv := mockingest.New("a-different-key")
	defer srv.Close()
	var logged []string
	s, cancel, wg := testSender(srv, func(c *SenderConfig) { c.Logf = func(f string, a ...any) { logged = append(logged, f) } })
	s.Emit(testEvent())
	waitFor(t, "quiet", func() bool { return s.Stats().Quiet })
	hits := srv.Hits
	s.Emit(testEvent())
	time.Sleep(100 * time.Millisecond)
	cancel()
	wg.Wait()
	if srv.Hits != hits || len(logged) != 1 {
		t.Errorf("must stop after 401: hits %d->%d logged=%v", hits, srv.Hits, logged)
	}
	for _, l := range logged {
		if strings.Contains(l, testKey) {
			t.Error("key in log")
		}
	}
}

func TestSenderDropsRejectedBatch(t *testing.T) {
	srv := mockingest.New(testKey)
	defer srv.Close()
	srv.Script("0", 422)
	s, cancel, wg := testSender(srv, nil)
	s.Emit(testEvent())
	waitFor(t, "drop", func() bool { return s.Stats().Dropped == 1 })
	cancel()
	wg.Wait()
	if srv.Hits != 1 {
		t.Errorf("a 422 must not be retried, hits=%d", srv.Hits)
	}
}

func TestSenderNeverBlocksWhenAPIIsDown(t *testing.T) {
	srv := mockingest.New(testKey)
	url := srv.URL
	srv.Close() // nothing listens any more
	s := NewSender(SenderConfig{URL: url, Key: testKey, Interval: 10 * time.Millisecond, Backoff: time.Millisecond, QueueSize: 10})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	start := time.Now()
	for i := 0; i < 1000; i++ {
		s.Emit(testEvent())
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatal("Emit blocked")
	}
	waitFor(t, "failure noted", func() bool { return s.Stats().LastError != "" })
	cancel()
	<-done
}
