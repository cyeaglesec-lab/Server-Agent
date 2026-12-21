package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"time"

	"darkeagle/internal/doctor"
)

// Status is what the daemon writes (atomically, every few seconds) for `darkeagle agent status`.
type Status struct {
	PID        int               `json:"pid"`
	Version    string            `json:"version"`
	StartedAt  time.Time         `json:"startedAt"`
	UpdatedAt  time.Time         `json:"updatedAt"`
	Collectors map[string]string `json:"collectors"`
	LogSource  string            `json:"logSource,omitempty"`
	Sent       uint64            `json:"eventsSent"`
	Dropped    uint64            `json:"eventsDropped"`
	LastOK     time.Time         `json:"lastAcceptedAt,omitempty"`
	LastError  string            `json:"lastError,omitempty"`
	Quiet      bool              `json:"stoppedByBadKey,omitempty"`
}

// Run is the daemon. It returns when ctx ends, after flushing the queue (up to 2 s).
func Run(ctx context.Context, cfg Config, version string, logf func(string, ...any)) error {
	debug.SetMemoryLimit(40 << 20) // keep the resident size small; the doctor re-run is the biggest allocator
	debug.SetGCPercent(50)

	env := doctor.NewEnv()
	env.Root = cfg.Root
	if cfg.RunCmd != nil {
		env.Run = cfg.RunCmd
	}
	host, _ := os.Hostname()
	pretty, _, _ := env.OSRelease()
	service := cfg.Service
	if service == "" {
		service = host // hosts must be distinguishable without a new field
	}
	hostInfo := map[string]string{"name": trunc(host, 253)}
	if pretty != "" {
		hostInfo["os"] = trunc(pretty, 128)
	}
	sender := NewSender(SenderConfig{URL: cfg.URL, Key: cfg.Key, Service: trunc(service, 128), Environment: trunc(cfg.Environment, 128),
		Version: version, Host: hostInfo, Logf: logf, Interval: cfg.SendEvery})
	h := &hostCtx{cfg: cfg, env: env, emit: sender.Emit, logf: logf}

	var wg sync.WaitGroup
	start := func(name string, f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					logf("collector %s stopped after an internal error: %v", name, r)
				}
			}()
			f()
		}()
	}
	st := Status{PID: os.Getpid(), Version: version, StartedAt: time.Now(), Collectors: map[string]string{}}
	var stMu sync.Mutex
	for _, n := range AllCollectors {
		st.Collectors[n] = "off"
	}
	on := func(n string) bool {
		if cfg.Collectors[n] {
			st.Collectors[n] = "running"
		}
		return cfg.Collectors[n]
	}

	start("sender", func() { sender.Run(ctx) })
	// proof of life for "a server stopped reporting"; always on. Carries only the fail2ban state (read-only checks).
	start("heartbeat", func() {
		every(ctx, h.cfg.step(15*time.Minute), func(bool) { h.emit(newEvent("host.heartbeat", time.Now(), h.fail2ban())) })
	})
	if ssh, sudo := on("ssh"), on("sudo"); ssh || sudo {
		src := h.logs(ctx, ssh, sudo)
		st.LogSource = src
		if src == "" {
			for _, n := range []string{"ssh", "sudo"} {
				if st.Collectors[n] == "running" {
					st.Collectors[n] = "unavailable: no readable journald or auth log"
				}
			}
			logf("ssh/sudo collectors idle: no readable journald or /var/log/auth.log (add the agent user to adm and systemd-journal)")
		}
	}
	if on("accounts") {
		start("accounts", func() { h.accounts(ctx) })
	}
	if on("ports") {
		start("ports", func() { h.ports(ctx) })
	}
	if on("persistence") {
		start("persistence", func() { h.persistence(ctx) })
	}
	if on("files") {
		start("files", func() { h.files(ctx) })
	}
	if on("metrics") {
		start("metrics", func() { h.metrics(ctx) })
	}
	if on("docker") {
		start("docker", func() { h.docker(ctx) })
	}
	if on("doctor") && cfg.DoctorEvery > 0 {
		start("doctor", func() { h.doctor(ctx, version) })
	} else {
		st.Collectors["doctor"] = "off"
	}

	if cfg.StatusFile != "" {
		write := func() {
			stMu.Lock()
			s := st
			stMu.Unlock()
			ss := sender.Stats()
			s.UpdatedAt, s.Sent, s.Dropped, s.LastOK, s.LastError, s.Quiet = time.Now(), ss.Sent, ss.Dropped, ss.LastOK, ss.LastError, ss.Quiet
			b, _ := json.Marshal(s)
			tmp := cfg.StatusFile + ".tmp"
			if os.WriteFile(tmp, b, 0o644) == nil {
				os.Rename(tmp, cfg.StatusFile)
			}
		}
		_ = os.MkdirAll(filepath.Dir(cfg.StatusFile), 0o755)
		start("status", func() { every(ctx, 10*time.Second, func(bool) { write() }) })
		defer write()
	}
	logf("started: collectors %v, sending to %s", enabled(st.Collectors), cfg.URL)
	<-ctx.Done()
	wg.Wait()
	return nil
}

func enabled(m map[string]string) []string {
	var o []string
	for _, n := range AllCollectors {
		if m[n] == "running" {
			o = append(o, n)
		}
	}
	return o
}
