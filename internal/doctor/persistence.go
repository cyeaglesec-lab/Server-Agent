package doctor

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

const recentDays = 7

var tmpExec = regexp.MustCompile(`(^|[\s;&|=(])(/tmp|/dev/shm|/var/tmp)/\S`)

func checkPersistence(e *Env) Result {
	var r Result
	cutoff := e.Now.Add(-recentDays * 24 * time.Hour)

	// cron files and systemd units: recently changed, or running something from a temp folder
	var recent, fromTmp []string
	scan := func(dir string, kind string, match func(name string) bool) {
		ents, err := e.ReadDir(dir)
		if err != nil {
			return
		}
		for _, d := range ents {
			if !match(d.Name()) {
				continue
			}
			p := dir + "/" + d.Name()
			info, err := e.Lstat(p)
			if err != nil || !info.Mode().IsRegular() {
				continue // symlinks (enabled units) are not edits
			}
			label := kind + " " + d.Name()
			if info.ModTime().After(cutoff) {
				recent = append(recent, label)
			}
			for _, l := range e.Lines(p) {
				if kind == "unit" && !strings.HasPrefix(l, "Exec") {
					continue
				}
				if tmpExec.MatchString(l) {
					fromTmp = append(fromTmp, label)
					break
				}
			}
		}
	}
	for _, d := range []string{"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron", "/var/spool/cron/crontabs"} {
		scan(d, "cron", func(n string) bool { return n != ".placeholder" && !strings.HasPrefix(n, ".") })
	}
	scan("/etc", "cron", func(n string) bool { return n == "crontab" })
	for _, d := range []string{"/etc/systemd/system", "/etc/systemd/system.attached"} {
		scan(d, "unit", func(n string) bool { return strings.HasSuffix(n, ".service") || strings.HasSuffix(n, ".timer") })
	}
	if _, err := e.ReadDir("/var/spool/cron/crontabs"); os.IsPermission(err) {
		r.skipRoot("users' personal crontabs (/var/spool/cron)")
	}
	if len(fromTmp) > 0 {
		r.add(Finding{ID: "persistence.runs-from-tmp", Check: "persistence", Severity: High,
			Title:    "A scheduled job or service starts a program from a temporary folder",
			What:     fmt.Sprintf("Cron jobs or systemd units run something from /tmp, /var/tmp or /dev/shm (%d found).", len(fromTmp)),
			Why:      "Temporary folders are writable by everyone and cleared on reboot. Real software does not run from there; malware that wants to survive a restart does.",
			Fix:      []string{"# look at the entries named below and decide if you know them", "sudo systemctl disable --now <unit>   # for a unit", "sudo rm /etc/cron.d/<file>   # for a cron file, after you saved a copy for review"},
			Evidence: evidenceList(fromTmp, 10), Count: len(fromTmp)})
	}
	if len(recent) > 0 {
		r.add(Finding{ID: "persistence.recent-change", Check: "persistence", Severity: Low,
			Title:    "Scheduled jobs or services changed in the last week",
			What:     fmt.Sprintf("Cron files or systemd units were modified within the last %d days (%d found).", recentDays, len(recent)),
			Why:      "A new job is how attackers come back after you clean up. Most of these will be your own changes; this is a prompt to confirm that.",
			Fix:      []string{"ls -l --time-style=long-iso /etc/cron.d /etc/systemd/system", "# anything you do not recognise: disable it and find out who added it"},
			Evidence: evidenceList(recent, 10), Count: len(recent)})
	}

	// processes running from temp folders or from a deleted binary
	var tmpProcs, deletedBad, deletedUpgrade []string
	unreadable := 0
	ents, _ := e.ReadDir("/proc")
	for _, d := range ents {
		if !isPID(d.Name()) {
			continue
		}
		exe, err := e.Readlink("/proc/" + d.Name() + "/exe")
		if err != nil {
			if os.IsPermission(err) {
				unreadable++
			}
			continue
		}
		comm := strings.TrimSpace(e.Text("/proc/" + d.Name() + "/comm"))
		if comm == "" {
			comm = "process"
		}
		label := fmt.Sprintf("%s (pid %s)", comm, d.Name())
		deleted := strings.HasSuffix(exe, " (deleted)")
		exe = strings.TrimSuffix(exe, " (deleted)")
		switch {
		case hasAnyPrefix(exe, []string{"/tmp/", "/dev/shm/", "/var/tmp/"}):
			tmpProcs = append(tmpProcs, label)
		case strings.HasPrefix(exe, "/memfd:") || (deleted && !hasAnyPrefix(exe, []string{"/usr/", "/bin/", "/sbin/", "/lib", "/opt/"})):
			deletedBad = append(deletedBad, label)
		case deleted:
			deletedUpgrade = append(deletedUpgrade, label)
		}
	}
	if len(tmpProcs)+len(deletedBad) > 0 {
		all := append(append([]string{}, tmpProcs...), deletedBad...)
		r.add(Finding{ID: "persistence.suspicious-process", Check: "persistence", Severity: High,
			Title:    "A running program lives in a temporary folder or has deleted itself",
			What:     fmt.Sprintf("Some programs run from /tmp-like folders or from a file that no longer exists (%d found).", len(all)),
			Why:      "Attack tools often start from /tmp and then delete their own file to hide. Ordinary services never do this.",
			Fix:      []string{"ls -l /proc/<pid>/exe   # see where it runs from (use the pid shown)", "sudo ss -tnp | grep <pid>   # what is it talking to?", "# if you do not know it: sudo kill -STOP <pid>, keep a copy with: sudo cp /proc/<pid>/exe /root/suspect.bin, then kill it"},
			Evidence: evidenceList(all, 10), Count: len(all)})
	}
	if len(deletedUpgrade) > 0 {
		r.add(Finding{ID: "persistence.needs-restart", Check: "persistence", Severity: Low,
			Title:    "Services are still running old, replaced program files",
			What:     fmt.Sprintf("Some programs run a system file that an update has since replaced (%d found).", len(deletedUpgrade)),
			Why:      "They keep the old code (and its bugs) in memory until restarted. This is normal right after updates, but it should not linger.",
			Fix:      []string{"sudo needrestart -r a   # Debian / Ubuntu, if installed", "sudo dnf needs-restarting   # RHEL family", "# or restart the services named below"},
			Evidence: evidenceList(deletedUpgrade, 10), Count: len(deletedUpgrade)})
	}
	if unreadable > 0 && !e.IsRoot() {
		r.Skipped = append(r.Skipped, Skip{fmt.Sprintf("where other users' programs run from (%d not visible)", unreadable), "needs root"})
	}
	return r
}
