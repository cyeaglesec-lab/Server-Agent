package doctor

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

func checkUpdates(e *Env) Result {
	var r Result
	fam := e.Family()
	switch fam {
	case "debian":
		sec, total, ok := aptPending(e)
		if ok && sec > 0 {
			sev := Medium
			if sec >= 10 {
				sev = High
			}
			r.add(Finding{ID: "updates.security-pending", Check: "updates", Severity: sev,
				Title: fmt.Sprintf("%d security updates are waiting to be installed", sec),
				What:  fmt.Sprintf("%d of the %d available package updates are security fixes.", sec, total),
				Why:   "Security updates close holes that are already public. Attackers scan for machines that have not installed them yet.",
				Fix:   []string{"sudo apt-get update && sudo apt-get upgrade", "# then restart services or reboot if asked"}, Count: sec})
		}
		if !unattendedOn(e) {
			r.add(Finding{ID: "updates.no-auto", Check: "updates", Severity: Low,
				Title: "Security updates do not install themselves",
				What:  "Automatic security updates (unattended-upgrades) are not switched on.",
				Why:   "Patches only help once they are installed. On a busy week nobody remembers to do it by hand.",
				Fix:   []string{"sudo apt-get install -y unattended-upgrades", "sudo dpkg-reconfigure -plow unattended-upgrades"}})
		}
		if e.Exists("/var/run/reboot-required") || e.Exists("/run/reboot-required") {
			r.add(rebootFinding())
		}
	case "rhel":
		if n, crit, ok := dnfSecurity(e); ok && n > 0 {
			sev := Medium
			if crit || n >= 10 {
				sev = High
			}
			r.add(Finding{ID: "updates.security-pending", Check: "updates", Severity: sev,
				Title: fmt.Sprintf("%d security updates are waiting to be installed", n),
				What:  fmt.Sprintf("The package system lists %d security advisories that are not installed yet.", n),
				Why:   "Security updates close holes that are already public. Attackers scan for machines that have not installed them yet.",
				Fix:   []string{"sudo dnf upgrade --security", "# then restart services or reboot if asked"}, Count: n})
		}
		if !e.ServiceActive("dnf-automatic-install.timer") && !dnfAutoEnabled(e) {
			r.add(Finding{ID: "updates.no-auto", Check: "updates", Severity: Low,
				Title: "Security updates do not install themselves",
				What:  "dnf-automatic is not switched on.",
				Why:   "Patches only help once they are installed. On a busy week nobody remembers to do it by hand.",
				Fix:   []string{"sudo dnf install -y dnf-automatic", "sudo sed -i 's/^apply_updates.*/apply_updates = yes/' /etc/dnf/automatic.conf", "sudo systemctl enable --now dnf-automatic.timer"}})
		}
		if _, err := e.Run("needs-restarting", "-r"); err != nil && e.Exists("/usr/bin/needs-restarting") {
			r.add(rebootFinding())
		}
	default:
		r.NotApplicable = "package manager not recognised (only Debian/Ubuntu and RHEL-family are checked)"
	}
	if age, ok := kernelAge(e); ok {
		days := int(age.Hours() / 24)
		if days > 365 {
			r.add(Finding{ID: "updates.old-kernel", Check: "updates", Severity: Medium,
				Title: "The running kernel is more than a year old",
				What:  fmt.Sprintf("The kernel that is running was built about %d days ago.", days),
				Why:   "Kernel bugs are the usual way an attacker who got in as a normal user becomes root. A kernel this old misses a year of fixes. Installed updates only take effect after a reboot.",
				Fix:   []string{"sudo apt-get update && sudo apt-get upgrade   # or: sudo dnf upgrade kernel", "sudo reboot"}})
		}
	}
	return r
}

func rebootFinding() Finding {
	return Finding{ID: "updates.reboot-required", Check: "updates", Severity: Medium,
		Title: "A reboot is needed to finish updates",
		What:  "Updates were installed that only take effect after a restart (usually the kernel).",
		Why:   "Until you reboot the machine keeps running the old, vulnerable code.",
		Fix:   []string{"sudo reboot   # pick a quiet moment"}}
}

// aptPending counts upgradable packages and how many come from a *-security pocket.
// Only stdout is read; apt prints a stability warning on stderr.
func aptPending(e *Env) (security, total int, ok bool) {
	out, err := e.Run("apt", "list", "--upgradable")
	if err == nil {
		for _, l := range strings.Split(out, "\n") {
			if !strings.Contains(l, "[upgradable from:") {
				continue
			}
			total++
			if f := strings.Fields(l); len(f) > 0 && strings.Contains(f[0], "-security") {
				security++
			}
		}
		return security, total, true
	}
	// Ubuntu's motd helper: "N of these updates are standard security updates."
	if m := regexp.MustCompile(`(\d+) of these updates are standard security updates`).FindStringSubmatch(e.Text("/var/lib/update-notifier/updates-available")); m != nil {
		fmt.Sscan(m[1], &security)
		return security, security, true
	}
	return 0, 0, false
}

func unattendedOn(e *Env) bool {
	if !e.Exists("/usr/bin/unattended-upgrade") {
		return false
	}
	return regexp.MustCompile(`(?m)^\s*APT::Periodic::Unattended-Upgrade\s+"1"`).MatchString(e.Text("/etc/apt/apt.conf.d/20auto-upgrades"))
}

func dnfAutoEnabled(e *Env) bool {
	out, err := e.Run("systemctl", "is-enabled", "dnf-automatic-install.timer")
	if err == nil && strings.TrimSpace(out) == "enabled" {
		return true
	}
	out, err = e.Run("systemctl", "is-enabled", "dnf-automatic.timer")
	return err == nil && strings.TrimSpace(out) == "enabled"
}

// dnfSecurity counts advisories from the cached metadata only (no network).
func dnfSecurity(e *Env) (n int, important bool, ok bool) {
	out, err := e.Run("dnf", "-q", "--cacheonly", "updateinfo", "list", "--security")
	if err != nil {
		return 0, false, false
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) >= 3 && strings.Contains(f[1], "/Sec.") {
			n++
			if strings.HasPrefix(f[1], "Critical") || strings.HasPrefix(f[1], "Important") {
				important = true
			}
		}
	}
	return n, important, true
}

var (
	reKernelISO  = regexp.MustCompile(`\((\d{4}-\d{2}-\d{2})\)`)
	reKernelCtim = regexp.MustCompile(`[A-Z][a-z]{2} ([A-Z][a-z]{2}) +(\d{1,2}) \d\d:\d\d:\d\d \w+ (\d{4})`)
)

// kernelAge reads the build date from /proc/version (Debian "(2024-02-01)" or "Tue Jan 23 14:59:35 UTC 2024").
func kernelAge(e *Env) (time.Duration, bool) {
	v := e.Text("/proc/version")
	var built time.Time
	var err error
	if m := reKernelISO.FindStringSubmatch(v); m != nil {
		built, err = time.Parse("2006-01-02", m[1])
	} else if m := reKernelCtim.FindStringSubmatch(v); m != nil {
		built, err = time.Parse("Jan 2 2006", m[1]+" "+m[2]+" "+m[3])
	} else {
		return 0, false
	}
	if err != nil {
		return 0, false
	}
	return e.Now.Sub(built), true
}
