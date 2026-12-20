package doctor

import (
	"strconv"
	"strings"
)

func (e *Env) sysctl(path string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(e.Text("/proc/sys/" + path)))
	return n, err == nil
}

func checkKernel(e *Env) Result {
	var r Result
	if !e.Exists("/proc/sys") {
		return Result{NotApplicable: "/proc/sys is not readable"}
	}
	fix := func(key, val string) []string {
		return []string{"echo '" + key + " = " + val + "' | sudo tee /etc/sysctl.d/90-darkeagle-" + strings.ReplaceAll(key, ".", "-") + ".conf", "sudo sysctl --system"}
	}
	if v, ok := e.sysctl("kernel/randomize_va_space"); ok && v != 2 {
		sev := Medium
		if v == 0 {
			sev = High
		}
		r.add(Finding{ID: "kernel.aslr", Check: "kernel", Severity: sev,
			Title: "Memory layout randomisation (ASLR) is weakened",
			What:  "kernel.randomize_va_space is " + strconv.Itoa(v) + " (the safe value is 2).",
			Why:   "ASLR makes memory-corruption bugs much harder to turn into a working attack. With it off, exploits become simple and reliable.",
			Fix:   fix("kernel.randomize_va_space", "2")})
	}
	if v, ok := e.sysctl("net/ipv4/conf/all/rp_filter"); ok && v == 0 {
		r.add(Finding{ID: "kernel.rp-filter", Check: "kernel", Severity: Low,
			Title: "The machine accepts packets with forged source addresses",
			What:  "net.ipv4.conf.all.rp_filter is 0 (off).",
			Why:   "Reverse-path filtering drops packets that claim to come from an address that could not reach us that way. It blunts spoofing and some flood attacks.",
			Fix:   fix("net.ipv4.conf.all.rp_filter", "1")})
	}
	if v, ok := e.sysctl("net/ipv4/ip_forward"); ok && v == 1 && !routesOnPurpose(e) {
		r.add(Finding{ID: "kernel.ip-forward", Check: "kernel", Severity: Low,
			Title: "The machine forwards network traffic between interfaces",
			What:  "net.ipv4.ip_forward is 1, but no Docker, Kubernetes, VPN or virtualisation software was found that needs it.",
			Why:   "Forwarding turns the server into a router. If an attacker gets a foothold it helps them pivot into your private network.",
			Fix:   fix("net.ipv4.ip_forward", "0")})
	}
	if v, ok := e.sysctl("fs/suid_dumpable"); ok && v == 1 {
		r.add(Finding{ID: "kernel.suid-dumpable", Check: "kernel", Severity: Medium,
			Title: "Crashing root programs write their memory to files anyone can read",
			What:  "fs.suid_dumpable is 1.",
			Why:   "A core dump of a setuid program can contain password hashes or keys, and with this setting it is created readable by the user who triggered the crash.",
			Fix:   fix("fs.suid_dumpable", "0")})
	}
	return r
}

// routesOnPurpose is true when something on the host normally needs ip_forward.
func routesOnPurpose(e *Env) bool {
	for _, p := range []string{"/var/run/docker.sock", "/etc/docker", "/etc/kubernetes", "/var/lib/kubelet", "/etc/wireguard", "/etc/openvpn", "/etc/libvirt", "/var/lib/lxc", "/etc/tailscale", "/var/lib/tailscale", "/etc/ipsec.conf"} {
		if e.Exists(p) {
			return true
		}
	}
	return false
}
