package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"darkeagle/internal/doctor"
)

type sink struct {
	mu sync.Mutex
	ev []Event
}

func (s *sink) emit(e Event) { s.mu.Lock(); s.ev = append(s.ev, e); s.mu.Unlock() }
func (s *sink) got() (out []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.ev {
		out = append(out, fmt.Sprintf("%s %s", e["change"], e["path"]))
	}
	sort.Strings(out)
	return
}

// runFiles starts the file collector on a fake root and returns a stop function.
func runFiles(t *testing.T, root, state string, s *sink) (stop func()) {
	h := &hostCtx{cfg: Config{Root: root, StateDir: state, Poll: 15 * time.Millisecond}, env: &doctor.Env{Root: root}, emit: s.emit, logf: t.Logf}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.files(ctx); close(done) }()
	return func() { cancel(); <-done }
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 300; i++ {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out: " + what)
}

func TestFileIntegrity(t *testing.T) {
	root, state := t.TempDir(), t.TempDir()
	write(t, root+"/etc/ssh/sshd_config", "PermitRootLogin no\n")
	write(t, root+"/etc/pam.d/sshd", "auth required pam_unix.so\n")
	write(t, root+"/etc/crontab", "# nothing\n")
	write(t, root+"/home/alice/.ssh/authorized_keys", "ssh-ed25519 AAAA secretkey alice@laptop\n")
	write(t, root+"/etc/shadow", "not watched here\n")

	// 1. first run: baseline only, nothing sent
	var s sink
	stop := runFiles(t, root, state, &s)
	eventually(t, "baseline file", func() bool { _, err := os.Stat(filepath.Join(state, baselineFile)); return err == nil })
	time.Sleep(100 * time.Millisecond)
	if g := s.got(); len(g) != 0 {
		t.Fatalf("first run reported %v", g)
	}
	if st, _ := os.Stat(filepath.Join(state, baselineFile)); st.Mode().Perm() != 0o600 {
		t.Errorf("baseline mode %v", st.Mode())
	}

	// 2. live changes: modified, created, removed (and an unwatched file is ignored)
	write(t, root+"/etc/ssh/sshd_config", "PermitRootLogin yes\n")
	write(t, root+"/etc/pam.d/evil", "auth sufficient pam_permit.so\n")
	os.Remove(root + "/home/alice/.ssh/authorized_keys")
	write(t, root+"/etc/shadow", "changed\n")
	want := []string{"created /etc/pam.d/evil", "modified /etc/ssh/sshd_config", "removed /home/alice/.ssh/authorized_keys"}
	eventually(t, "three changes", func() bool { return strings.Join(s.got(), "|") == strings.Join(want, "|") })
	stop()

	// 3. a change while the agent is stopped is reported on the next start; an unchanged restart reports nothing
	write(t, root+"/etc/ld.so.preload", "/tmp/evil.so\n")
	var s2 sink
	stop = runFiles(t, root, state, &s2)
	eventually(t, "change made while stopped", func() bool { return strings.Join(s2.got(), "|") == "created /etc/ld.so.preload" })
	stop()
	var s3 sink
	stop = runFiles(t, root, state, &s3)
	time.Sleep(150 * time.Millisecond)
	stop()
	if g := s3.got(); len(g) != 0 {
		t.Errorf("unchanged restart reported %v", g)
	}

	// never content, never hashes
	all := fmt.Sprint(s.ev, s2.ev)
	for _, bad := range []string{"secretkey", "PermitRootLogin", "pam_permit", "evil.so"} {
		if strings.Contains(all, bad) {
			t.Errorf("%q leaked into events", bad)
		}
	}
	for _, e := range s.ev {
		if len(e) != 5 { // id, type, ts, path, change
			t.Errorf("unexpected fields: %v", e)
		}
	}
}

func TestFileIntegrityWithoutStateDir(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/etc/crontab", "a\n")
	var s sink
	stop := runFiles(t, root, "", &s)
	time.Sleep(100 * time.Millisecond)
	write(t, root+"/etc/crontab", "b\n")
	eventually(t, "memory-only baseline still detects", func() bool { return strings.Join(s.got(), "|") == "modified /etc/crontab" })
	stop()
}

// Files the agent user can stat but not read are tracked by size and time; files it cannot see are skipped.
func TestFingerprintFallback(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read everything")
	}
	root := t.TempDir()
	write(t, root+"/etc/sudoers", "root ALL=(ALL) ALL\n")
	os.Chmod(root+"/etc/sudoers", 0)
	h := &hostCtx{cfg: Config{Root: root}}
	a, ok := h.fingerprint("/etc/sudoers")
	if !ok {
		t.Fatal("stat-only file skipped")
	}
	os.Chmod(root+"/etc/sudoers", 0o644)
	os.WriteFile(root+"/etc/sudoers", []byte("root ALL=(ALL) NOPASSWD: ALL\n"), 0)
	os.Chmod(root+"/etc/sudoers", 0)
	if b, _ := h.fingerprint("/etc/sudoers"); a == b {
		t.Error("size change not noticed")
	}
	if _, ok := h.fingerprint("/root/.ssh/authorized_keys"); ok {
		t.Error("invisible file not skipped")
	}
}

func TestFail2ban(t *testing.T) {
	run := func(out string, err error) func(string, ...string) (string, error) {
		return func(name string, args ...string) (string, error) {
			if name == "systemctl" {
				return "active\n", nil
			}
			return out, err
		}
	}
	mk := func(files ...string) *hostCtx {
		root := t.TempDir()
		write(t, root+"/run/systemd/system/x", "")
		for _, f := range files {
			write(t, root+f, "")
		}
		return &hostCtx{env: &doctor.Env{Root: root}}
	}
	// active, readable status with an sshd jail
	h := mk()
	h.env.Run = run("Status\n|- Number of jail:\t2\n`- Jail list:\tnginx-http-auth, sshd\n", nil)
	if e := h.fail2ban(); e["fail2ban"] != "active" || e["sshdJail"] != true {
		t.Errorf("active+jail: %v", e)
	}
	// active, readable, no sshd jail
	h.env.Run = run("Status\n|- Number of jail:\t1\n`- Jail list:\tnginx-http-auth\n", nil)
	if e := h.fail2ban(); e["sshdJail"] != false {
		t.Errorf("no sshd jail: %v", e)
	}
	// active but the socket is root-only: sshdJail left out
	h.env.Run = run("", fmt.Errorf("exit status 255"))
	if e := h.fail2ban(); e["fail2ban"] != "active" || len(e) != 1 {
		t.Errorf("unreadable: %v", e)
	}
	// binary present, service not running
	h2 := mk("/usr/bin/fail2ban-client")
	h2.env.Run = func(string, ...string) (string, error) { return "inactive\n", fmt.Errorf("exit 3") }
	if e := h2.fail2ban(); e["fail2ban"] != "installed" || len(e) != 1 {
		t.Errorf("installed: %v", e)
	}
	// nothing there
	h3 := mk()
	h3.env.Run = h2.env.Run
	if e := h3.fail2ban(); e["fail2ban"] != "missing" {
		t.Errorf("missing: %v", e)
	}
}
