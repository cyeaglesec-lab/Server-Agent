package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Files whose change usually means a break-in or a backdoor. passwd/shadow/group and cron/systemd units
// have their own collectors (accounts, persistence) and are not repeated here.
var watchPatterns = []string{
	"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*",
	"/etc/sudoers", "/etc/sudoers.d/*",
	"/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys",
	"/etc/ld.so.preload", "/etc/pam.d/*", "/etc/crontab",
}

const baselineFile = "file-baseline.json"

// fingerprint is a SHA-256 of the content, or, for a file the agent user may stat but not read (the agent
// runs without privileges, so /etc/sudoers is typically like that), of its size and modification time.
// It is kept only in the local baseline and never sent.
func (h *hostCtx) fingerprint(p string) (string, bool) {
	if f, err := os.Open(h.cfg.Root + p); err == nil {
		defer f.Close()
		sum := sha256.New()
		if _, err := io.Copy(sum, io.LimitReader(f, 8<<20)); err == nil {
			return hex.EncodeToString(sum.Sum(nil)), true
		}
	}
	if st, err := os.Stat(h.cfg.Root + p); err == nil && !st.IsDir() {
		sum := sha256.Sum256([]byte(fmt.Sprintf("meta|%d|%d", st.Size(), st.ModTime().UnixNano())))
		return hex.EncodeToString(sum[:]), true
	}
	return "", false // unreadable and not even visible: skipped quietly
}

func (h *hostCtx) scanFiles() map[string]string {
	cur := map[string]string{}
	for _, pat := range watchPatterns {
		matches, _ := filepath.Glob(h.cfg.Root + pat)
		for _, m := range matches {
			p := strings.TrimPrefix(m, h.cfg.Root)
			if len(cur) >= 500 { // shortcut: 500 files is far above what these patterns match; raise if a host has more pam/sudoers.d entries
				return cur
			}
			if fp, ok := h.fingerprint(p); ok {
				cur[p] = fp
			}
		}
	}
	return cur
}

func (h *hostCtx) loadBaseline() (map[string]string, bool) {
	if h.cfg.StateDir == "" {
		return nil, false
	}
	b, err := os.ReadFile(filepath.Join(h.cfg.StateDir, baselineFile))
	if err != nil {
		return nil, false
	}
	var m struct{ Files map[string]string }
	if json.Unmarshal(b, &m) != nil || m.Files == nil {
		return nil, false
	}
	return m.Files, true
}

func (h *hostCtx) saveBaseline(m map[string]string) bool {
	if h.cfg.StateDir == "" {
		return false
	}
	b, _ := json.Marshal(map[string]any{"Files": m})
	tmp := filepath.Join(h.cfg.StateDir, baselineFile+".tmp")
	if os.WriteFile(tmp, b, 0o600) != nil {
		return false
	}
	return os.Rename(tmp, filepath.Join(h.cfg.StateDir, baselineFile)) == nil
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return '?'
		}
		return r
	}, s)
}

// files reports created / modified / removed for the watched files. The first run (no saved baseline)
// only records; later runs, including after a restart or reboot, report differences from the saved one.
func (h *hostCtx) files(ctx context.Context) {
	prev, have := h.loadBaseline()
	warned := false
	every(ctx, h.cfg.step(60*time.Second), func(first bool) {
		cur := h.scanFiles()
		if have {
			var events []Event
			for p, fp := range cur {
				old, seen := prev[p]
				switch {
				case !seen:
					events = append(events, Event{"path": trunc(printable(p), 256), "change": "created"})
				case old != fp:
					events = append(events, Event{"path": trunc(printable(p), 256), "change": "modified"})
				}
			}
			for p := range prev {
				if _, still := cur[p]; still {
					continue
				}
				if _, err := os.Lstat(h.cfg.Root + p); os.IsNotExist(err) {
					events = append(events, Event{"path": trunc(printable(p), 256), "change": "removed"})
				} else {
					cur[p] = prev[p] // cannot see it right now (permissions): not the same as gone
				}
			}
			sort.Slice(events, func(i, j int) bool { return fmt.Sprint(events[i]["path"]) < fmt.Sprint(events[j]["path"]) })
			if len(events) > 50 { // shortcut: a mass change (package upgrade) is reported as its first 50 files
				events = events[:50]
			}
			for _, e := range events {
				h.emit(newEvent("host.file_changed", time.Now(), e))
			}
		}
		changed := !have || len(cur) != len(prev)
		for p, fp := range cur {
			changed = changed || prev[p] != fp
		}
		if changed && !h.saveBaseline(cur) && !warned {
			h.logf("file integrity baseline is kept in memory only (cannot write %q); changes made while the agent is stopped will not be noticed", h.cfg.StateDir)
			warned = true
		}
		prev, have = cur, true
	})
}

// fail2ban reports whether the protection is there (read-only): "active" (service running), "installed"
// (program present, not running) or "missing". sshdJail is added only when `fail2ban-client status` can be
// read without root, which needs a socket most installs keep root-only; then it is simply left out.
func (h *hostCtx) fail2ban() Event {
	state := "missing"
	switch {
	case h.env.ServiceActive("fail2ban", "fail2ban-server"):
		state = "active"
	default:
		for _, p := range []string{"/usr/bin/fail2ban-client", "/usr/local/bin/fail2ban-client", "/usr/sbin/fail2ban-client", "/usr/bin/fail2ban-server", "/usr/local/bin/fail2ban-server"} {
			if h.env.Exists(p) {
				state = "installed"
			}
		}
	}
	e := Event{"fail2ban": state}
	if state == "active" {
		if out, err := h.env.Run("fail2ban-client", "status"); err == nil && strings.Contains(out, "Jail list") {
			jail := false
			_, list, _ := strings.Cut(out, "Jail list:")
			for _, j := range strings.Split(list, ",") {
				if j = strings.TrimSpace(j); j == "sshd" || j == "ssh" {
					jail = true
				}
			}
			e["sshdJail"] = jail
		}
	}
	return e
}
