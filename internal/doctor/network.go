package doctor

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

type listener struct {
	Addr  net.IP
	Port  int
	Inode string
}

type svcInfo struct {
	Name string
	Sev  Severity
}

var exposedPorts = map[int]svcInfo{
	5432: {"PostgreSQL", High}, 3306: {"MySQL/MariaDB", High}, 6379: {"Redis", High}, 27017: {"MongoDB", High},
	9200: {"Elasticsearch", High}, 11211: {"memcached", High}, 2375: {"Docker API", Critical},
	2379: {"etcd", High}, 10250: {"Kubernetes kubelet", High},
}

func checkNetwork(e *Env) Result {
	var r Result
	ls := append(parseProcNet(e.Text("/proc/net/tcp"), false), parseProcNet(e.Text("/proc/net/tcp6"), true)...)
	if len(ls) == 0 && !e.Exists("/proc/net/tcp") {
		return Result{NotApplicable: "/proc/net is not readable"}
	}
	names, unknown := processNames(e, ls)
	if unknown > 0 && !e.IsRoot() {
		r.skipRoot("names of the programs behind some listening ports")
	}
	redisAuth := redisAuthState(e)
	mongoAuth := mongoAuthState(e)
	seen := map[int]bool{}
	for _, l := range ls {
		info, ok := exposedPorts[l.Port]
		if !ok || seen[l.Port] || !publicBind(l.Addr) {
			continue
		}
		seen[l.Port] = true
		proc := names[l.Inode]
		if proc == "" {
			proc = "unknown program"
		}
		sev := info.Sev
		authNote := ""
		switch l.Port {
		case 6379:
			sev, authNote = authSeverity(redisAuth)
		case 27017:
			sev, authNote = authSeverity(mongoAuth)
		}
		bind := l.Addr.String()
		if l.Addr.IsUnspecified() {
			bind = "all interfaces"
		}
		r.add(Finding{ID: fmt.Sprintf("network.public-%d", l.Port), Check: "network", Severity: sev,
			Title: info.Name + " is reachable from outside the machine",
			What:  fmt.Sprintf("%s is listening on port %d on %s, not only on localhost.%s", info.Name, l.Port, bind, authNote),
			Why:   "Databases and caches are built to be used by your own application. Open to the network they get found by scanners within hours, and a weak or missing password means data theft or a ransom note.",
			Fix: []string{
				"# make the service listen on localhost only (or on a private address), then restart it",
				fmt.Sprintf("# example: set `bind 127.0.0.1` / `listen_addresses = 'localhost'` in the %s config", info.Name),
				fmt.Sprintf("sudo ufw deny %d/tcp   # or the same rule in your cloud firewall / security group", l.Port),
			},
			Evidence: []string{fmt.Sprintf("port %d (%s) on %s", l.Port, proc, bind)}, Count: 1})
	}
	return r
}

func authSeverity(state string) (Severity, string) {
	switch state {
	case "none":
		return Critical, " It does not ask for a password, so anyone who connects can read and change everything."
	case "unknown":
		return High, " The tool could not read the configuration to see whether a password is required."
	}
	return High, ""
}

// redisAuthState: "on", "none" or "unknown", from config names only (the password itself is never kept).
func redisAuthState(e *Env) string {
	for _, p := range []string{"/etc/redis/redis.conf", "/etc/redis.conf", "/etc/redis/6379.conf"} {
		if !e.Exists(p) {
			continue
		}
		lines := e.Lines(p)
		if lines == nil {
			return "unknown"
		}
		for _, l := range lines {
			f := strings.Fields(strings.ToLower(l))
			if len(f) >= 2 && f[0] == "requirepass" {
				return "on"
			}
			if len(f) >= 2 && f[0] == "user" && f[1] == "default" && !contains(f, "nopass") {
				for _, w := range f {
					if strings.HasPrefix(w, ">") || strings.HasPrefix(w, "#") {
						return "on"
					}
				}
			}
		}
		return "none"
	}
	return "unknown"
}

func mongoAuthState(e *Env) string {
	if !e.Exists("/etc/mongod.conf") {
		return "unknown"
	}
	txt := e.Text("/etc/mongod.conf")
	if txt == "" {
		return "unknown"
	}
	in := false
	for _, l := range strings.Split(txt, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(l, "security:") {
			in = true
		} else if len(l) > 0 && l[0] != ' ' && l[0] != '#' {
			in = false
		}
		if in && strings.HasPrefix(t, "authorization:") && strings.Contains(t, "enabled") {
			return "on"
		}
	}
	return "none"
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// publicBind is true for wildcard addresses and for addresses that are not loopback or private.
func publicBind(ip net.IP) bool {
	if ip.IsUnspecified() {
		return true
	}
	return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast())
}

// parseProcNet reads /proc/net/tcp or tcp6 and returns LISTEN sockets.
func parseProcNet(txt string, v6 bool) []listener {
	var out []listener
	for i, l := range strings.Split(txt, "\n") {
		f := strings.Fields(l)
		if i == 0 || len(f) < 10 || f[3] != "0A" {
			continue
		}
		addr, port, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		p, err := strconv.ParseUint(port, 16, 16)
		ip := hexIP(addr)
		if err != nil || ip == nil {
			continue
		}
		out = append(out, listener{Addr: ip, Port: int(p), Inode: f[9]})
	}
	return out
}

// hexIP decodes the kernel's per-32-bit-word little-endian hex form.
func hexIP(h string) net.IP {
	if len(h) != 8 && len(h) != 32 {
		return nil
	}
	ip := make(net.IP, len(h)/2)
	for w := 0; w < len(h)/8; w++ {
		for b := 0; b < 4; b++ {
			v, err := strconv.ParseUint(h[w*8+b*2:w*8+b*2+2], 16, 8)
			if err != nil {
				return nil
			}
			ip[w*4+3-b] = byte(v)
		}
	}
	if len(ip) == 16 {
		if v4 := ip.To4(); v4 != nil {
			return v4 // ::ffff:a.b.c.d
		}
	}
	return ip
}

// processNames maps socket inodes to program names where /proc lets us look.
func processNames(e *Env, ls []listener) (map[string]string, int) {
	want := map[string]bool{}
	for _, l := range ls {
		want[l.Inode] = true
	}
	names := map[string]string{}
	ents, _ := e.ReadDir("/proc")
	for _, d := range ents {
		if !isPID(d.Name()) {
			continue
		}
		fds, err := e.ReadDir("/proc/" + d.Name() + "/fd")
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := e.Readlink("/proc/" + d.Name() + "/fd/" + fd.Name())
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
			if want[inode] {
				names[inode] = strings.TrimSpace(e.Text("/proc/" + d.Name() + "/comm"))
			}
		}
	}
	unknown := 0
	for _, l := range ls {
		if names[l.Inode] == "" {
			unknown++
		}
	}
	return names, unknown
}

// Listening is a TCP socket in LISTEN state, for the agent's port collector.
type Listening struct {
	Addr  net.IP
	Port  int
	V6    bool
	Inode string
	Proc  string // "" when the program is not readable
}

// ListeningSockets lists listeners; names are filled in only for the inodes in wantNames (nil = all).
func ListeningSockets(e *Env, wantNames func(inode string) bool) []Listening {
	var all []listener
	var out []Listening
	for i, txt := range []string{e.Text("/proc/net/tcp"), e.Text("/proc/net/tcp6")} {
		for _, l := range parseProcNet(txt, i == 1) {
			all = append(all, l)
			out = append(out, Listening{Addr: l.Addr, Port: l.Port, V6: i == 1, Inode: l.Inode})
		}
	}
	var need []listener
	for _, l := range all {
		if wantNames == nil || wantNames(l.Inode) {
			need = append(need, l)
		}
	}
	if len(need) > 0 {
		names, _ := processNames(e, need)
		for i := range out {
			out[i].Proc = names[out[i].Inode]
		}
	}
	return out
}

// PublicBind is true for wildcard addresses and addresses that are not loopback or private.
func PublicBind(ip net.IP) bool { return publicBind(ip) }
