package doctor

import "strings"

func checkLogging(e *Env) Result {
	var r Result
	auditd := e.ServiceActive("auditd", "auditd")
	journalPersistent := e.Exists("/var/log/journal") || strings.Contains(strings.ToLower(e.Text("/etc/systemd/journald.conf")), "\nstorage=persistent")
	syslog := e.ServiceActive("rsyslog", "rsyslogd") || e.ServiceActive("syslog-ng", "syslog-ng")
	if !auditd && !journalPersistent && !syslog {
		r.add(Finding{ID: "logging.not-persistent", Check: "logging", Severity: Medium,
			Title: "Logs are not kept across reboots",
			What:  "No persistent journal, no syslog service and no auditd were found.",
			Why:   "After an incident the logs are what tell you what happened. If they vanish at reboot (or when an attacker restarts the machine) you are blind.",
			Fix:   []string{"sudo mkdir -p /var/log/journal && sudo systemd-tmpfiles --create --prefix /var/log/journal", "sudo sed -i 's/^#\\?Storage=.*/Storage=persistent/' /etc/systemd/journald.conf && sudo systemctl restart systemd-journald"}})
	}
	if !auditd {
		r.add(Finding{ID: "logging.no-auditd", Check: "logging", Severity: Low,
			Title: "No audit trail of who did what on the machine",
			What:  "auditd is not running.",
			Why:   "auditd records logins, sudo use and file changes in a form that is hard to tamper with. It is optional, but it makes investigations far easier.",
			Fix:   []string{"sudo apt-get install -y auditd   # or: sudo dnf install -y audit", "sudo systemctl enable --now auditd"}})
	}
	if !e.ServiceActive("chronyd", "chronyd") && !e.ServiceActive("chrony", "chronyd") && !e.ServiceActive("systemd-timesyncd", "systemd-timesyn") &&
		!e.ServiceActive("ntpd", "ntpd") && !e.ServiceActive("ntpsec", "ntpd") {
		r.add(Finding{ID: "logging.no-time-sync", Check: "logging", Severity: Low,
			Title: "The clock is not kept in sync",
			What:  "No time service (chrony, systemd-timesyncd, ntpd) is running.",
			Why:   "A clock that drifts makes logs hard to line up across machines, and breaks TLS certificates and login codes.",
			Fix:   []string{"sudo apt-get install -y chrony   # or: sudo dnf install -y chrony", "sudo systemctl enable --now chrony   # the unit is called chronyd on RHEL"}})
	}
	return r
}
