package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"darkeagle/internal/doctor"
)

var portProc = regexp.MustCompile(`^[A-Za-z0-9_.:+@-]{1,64}$`)

type hostCtx struct {
	cfg  Config
	env  *doctor.Env
	emit func(Event)
	logf func(string, ...any)
}

// every runs fn now and then at each tick until ctx ends. fn gets true on the first call.
func every(ctx context.Context, d time.Duration, fn func(first bool)) {
	fn(true)
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fn(false)
		}
	}
}

// ---- ssh + sudo (log lines) ----

func (h *hostCtx) logs(ctx context.Context, ssh, sudo bool) string {
	lines, src := openLogs(ctx, h.cfg, h.logf)
	go func() {
		var dd sshDedup
		for l := range lines {
			var e Event
			var ok bool
			var typ string
			switch {
			case ssh && (l.Prog == "sshd" || l.Prog == "sshd-session"):
				var conn string
				var kind sshKind
				if e, conn, kind, ok = parseSSH(l.Msg); ok {
					ok = dd.keep(conn, kind, time.Now())
				}
				typ = "host.ssh_auth"
			case sudo && l.Prog == "sudo":
				e, ok = parseSudo(l.Msg)
				typ = "host.sudo"
			}
			if ok {
				h.emit(newEvent(typ, l.TS, e))
			}
		}
	}()
	return src
}

// ---- account files (metadata only) ----

type fileState struct {
	size int64
	mod  time.Time
}

func (h *hostCtx) accounts(ctx context.Context) {
	files := map[string]string{"/etc/passwd": "passwd", "/etc/group": "group", "/etc/shadow": "shadow"}
	prev := map[string]fileState{}
	every(ctx, h.cfg.step(30*time.Second), func(first bool) {
		for p, name := range files {
			st, err := h.env.Stat(p)
			if err != nil {
				continue
			}
			cur := fileState{st.Size(), st.ModTime()}
			old, seen := prev[p]
			prev[p] = cur
			if first || !seen || (old == cur) {
				continue
			}
			change := "modified"
			if cur.size > old.size {
				change = "added"
			} else if cur.size < old.size {
				change = "removed"
			}
			h.emit(newEvent("host.account_change", time.Now(), Event{"file": name, "change": change}))
		}
	})
}

// ---- listening ports ----

func scopeOf(ip net.IP) string {
	switch {
	case ip.IsUnspecified():
		return "all"
	case ip.IsLoopback():
		return "loopback"
	case ip.IsPrivate() || ip.IsLinkLocalUnicast():
		return "private"
	}
	return "public"
}

func (h *hostCtx) ports(ctx context.Context) {
	known := map[string]string{} // "tcp|addr|port" -> process name last seen
	inodes := map[string]bool{}
	every(ctx, h.cfg.step(10*time.Second), func(first bool) {
		// program names are looked up only for sockets we have not seen before (the /proc walk is the costly part)
		ls := doctor.ListeningSockets(h.env, func(in string) bool { return !inodes[in] })
		inodes = map[string]bool{}
		for _, l := range ls {
			inodes[l.Inode] = true
		}
		sort.Slice(ls, func(i, j int) bool { return ls[i].Port < ls[j].Port })
		initialSent := 0
		for _, l := range ls {
			proto := "tcp"
			if l.V6 {
				proto = "tcp6"
			}
			key := fmt.Sprintf("%s|%s|%d", proto, l.Addr, l.Port)
			old, seen := known[key]
			if seen && (l.Proc == "" || l.Proc == old) {
				continue
			}
			known[key] = l.Proc
			if first && initialSent >= 200 {
				continue
			}
			ev := Event{"port": l.Port, "proto": proto, "addr": l.Addr.String(), "scope": scopeOf(l.Addr), "initial": first}
			if l.Proc != "" && portProc.MatchString(l.Proc) {
				ev["process"] = l.Proc
			}
			if first {
				initialSent++
			}
			h.emit(newEvent("host.port_listen", time.Now(), ev))
		}
	})
}

// ---- cron and systemd units (metadata only) ----

var cronDirs = []string{"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron/crontabs", "/var/spool/cron"}

func (h *hostCtx) scanPersistence() map[string]struct {
	fileState
	kind, name string
} {
	type ent = struct {
		fileState
		kind, name string
	}
	out := map[string]ent{}
	add := func(p, kind string) {
		if st, err := h.env.Lstat(p); err == nil && !st.IsDir() {
			out[p] = ent{fileState{st.Size(), st.ModTime()}, kind, path.Base(p)}
		}
	}
	add("/etc/crontab", "cron")
	for _, d := range cronDirs {
		ents, _ := h.env.ReadDir(d)
		for _, e := range ents {
			if !strings.HasPrefix(e.Name(), ".") {
				add(d+"/"+e.Name(), "cron")
			}
		}
	}
	unitKind := func(n string) string {
		switch {
		case strings.HasSuffix(n, ".service"):
			return "systemd_service"
		case strings.HasSuffix(n, ".timer"):
			return "systemd_timer"
		}
		return ""
	}
	const sysd = "/etc/systemd/system"
	top, _ := h.env.ReadDir(sysd)
	for _, e := range top {
		if k := unitKind(e.Name()); k != "" {
			add(sysd+"/"+e.Name(), k)
		} else if strings.HasSuffix(e.Name(), ".wants") || strings.HasSuffix(e.Name(), ".requires") {
			sub, _ := h.env.ReadDir(sysd + "/" + e.Name())
			for _, s := range sub {
				if k := unitKind(s.Name()); k != "" {
					add(sysd+"/"+e.Name()+"/"+s.Name(), k)
				}
			}
		}
	}
	return out
}

func (h *hostCtx) persistence(ctx context.Context) {
	type ent = struct {
		fileState
		kind, name string
	}
	var prev map[string]ent
	every(ctx, h.cfg.step(60*time.Second), func(first bool) {
		cur := h.scanPersistence()
		if !first {
			for p, c := range cur {
				old, seen := prev[p]
				change := ""
				switch {
				case !seen:
					change = "added"
				case old.fileState != c.fileState:
					change = "modified"
				}
				if change != "" {
					h.emit(newEvent("host.persistence_change", time.Now(), Event{"kind": c.kind, "change": change, "name": trunc(c.name, 128)}))
				}
			}
			for p, o := range prev {
				if _, still := cur[p]; !still {
					h.emit(newEvent("host.persistence_change", time.Now(), Event{"kind": o.kind, "change": "removed", "name": trunc(o.name, 128)}))
				}
			}
		}
		prev = cur
	})
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ---- docker (only if the agent user can use the socket) ----

func (h *hostCtx) docker(ctx context.Context) {
	seen := map[string]bool{}
	warned := false
	every(ctx, h.cfg.step(10*time.Second), func(first bool) {
		sock := h.cfg.Root + h.cfg.DockerSock
		body, err := doctor.UnixGet(sock, "/containers/json")
		if err != nil {
			if !warned && !os.IsNotExist(err) && first {
				h.logf("docker collector idle: cannot use %s (add the agent user to the docker group to enable it; that is root-equivalent, so it is your choice)", h.cfg.DockerSock)
				warned = true
			}
			return
		}
		var list []struct{ Id string }
		if json.Unmarshal(body, &list) != nil {
			return
		}
		for _, c := range list {
			if seen[c.Id] {
				continue
			}
			seen[c.Id] = true
			raw, err := doctor.UnixGet(sock, "/containers/"+c.Id+"/json")
			if err != nil {
				continue
			}
			if ev, ok := containerEvent(raw, first); ok {
				h.emit(newEvent("host.container_start", time.Now(), ev))
			}
		}
	})
}

func containerEvent(raw []byte, initial bool) (Event, bool) {
	var in struct {
		Name   string
		Config struct{ Image string }
		Host   struct {
			Privileged  bool
			NetworkMode string
			PidMode     string
			Binds       []string
		} `json:"HostConfig"`
		Net struct {
			Ports map[string][]struct{ HostIp, HostPort string }
		} `json:"NetworkSettings"`
	}
	if json.Unmarshal(raw, &in) != nil {
		return nil, false
	}
	sock := false
	for _, b := range in.Host.Binds {
		sock = sock || strings.Contains(b, "docker.sock")
	}
	var ports []int
	for _, binds := range in.Net.Ports {
		for _, b := range binds {
			var p int
			if (b.HostIp == "0.0.0.0" || b.HostIp == "::" || b.HostIp == "") && len(ports) < 32 {
				fmt.Sscan(b.HostPort, &p)
				if p > 0 && p < 65536 {
					ports = append(ports, p)
				}
			}
		}
	}
	sort.Ints(ports)
	ev := Event{"name": trunc(strings.TrimPrefix(in.Name, "/"), 128), "privileged": in.Host.Privileged,
		"hostNetwork": in.Host.NetworkMode == "host", "hostPid": in.Host.PidMode == "host", "mountsDockerSock": sock, "initial": initial}
	if in.Config.Image != "" {
		ev["image"] = trunc(in.Config.Image, 200)
	}
	if len(ports) > 0 {
		ev["publicPorts"] = ports
	}
	return ev, true
}

// ---- doctor ----

func (h *hostCtx) doctor(ctx context.Context, version string) {
	if h.cfg.DoctorEvery == 0 {
		return
	}
	run := func() {
		rep, err := doctor.Run(h.env, nil, version)
		if err != nil {
			return
		}
		fs := []map[string]string{}
		for _, f := range rep.Findings {
			if len(fs) < 100 {
				fs = append(fs, map[string]string{"id": f.ID, "severity": f.Severity.String()})
			}
		}
		skipped := 0
		for _, c := range rep.Checks {
			skipped += len(c.Skipped)
		}
		h.emit(newEvent("host.doctor_result", time.Now(), Event{"score": rep.Score.Value, "ranAsRoot": rep.Host.Root,
			"counts": rep.Counts, "findings": fs, "skipped": skipped}))
	}
	if !sleepCtx(ctx, h.cfg.step(30*time.Second)) { // let the host settle after boot, keep startup cheap
		return
	}
	run()
	every2 := time.NewTicker(h.cfg.DoctorEvery)
	defer every2.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-every2.C:
			run()
		}
	}
}
