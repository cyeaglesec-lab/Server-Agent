package doctor

import "strings"

func checkFirewall(e *Env) Result {
	var r Result
	if firewallActive(e) {
		return r
	}
	if !e.IsRoot() {
		r.skipRoot("firewall rules (iptables / nftables)")
		return r
	}
	r.add(Finding{ID: "firewall.none", Check: "firewall", Severity: Medium,
		Title: "No firewall is active",
		What:  "ufw, firewalld, nftables and iptables all look empty or switched off.",
		Why:   "Without a firewall every service that listens on this machine is reachable from the internet, including ones you forgot about. A firewall is the safety net for mistakes.",
		Fix: []string{
			"# Debian / Ubuntu. Allow SSH first, or you lock yourself out:",
			"sudo ufw allow OpenSSH && sudo ufw allow 80,443/tcp && sudo ufw --force enable",
			"# RHEL / Rocky / Alma:",
			"sudo systemctl enable --now firewalld && sudo firewall-cmd --permanent --add-service=ssh && sudo firewall-cmd --reload",
			"# or use your cloud provider's firewall / security group",
		}})
	return r
}

// firewallActive is best effort and read-only. Without root only ufw, firewalld and
// the nftables service are visible; the kernel rule tables need root.
func firewallActive(e *Env) bool {
	if strings.Contains(strings.ReplaceAll(e.Text("/etc/ufw/ufw.conf"), " ", ""), "ENABLED=yes") {
		return true
	}
	if e.ServiceActive("firewalld", "firewalld") {
		return true
	}
	if e.ServiceActive("nftables") && len(e.Lines("/etc/nftables.conf")) > 3 {
		return true
	}
	if !e.IsRoot() {
		return false
	}
	if out, err := e.Run("nft", "list", "ruleset"); err == nil && (strings.Contains(out, " accept") || strings.Contains(out, " drop") || strings.Contains(out, " reject")) {
		return true
	}
	if out, err := e.Run("iptables", "-S"); err == nil {
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "-A INPUT ") || strings.HasPrefix(l, "-P INPUT DROP") || strings.HasPrefix(l, "-P INPUT REJECT") {
				return true
			}
		}
	}
	return false
}
