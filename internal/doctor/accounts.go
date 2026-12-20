package doctor

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type passwdEntry struct {
	Name, Shell, Home string
	UID               int
}

func parsePasswd(txt string) []passwdEntry {
	var out []passwdEntry
	for _, l := range strings.Split(txt, "\n") {
		f := strings.Split(l, ":")
		if len(f) < 7 || strings.HasPrefix(l, "#") {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		if err != nil {
			continue
		}
		out = append(out, passwdEntry{Name: f[0], UID: uid, Home: f[5], Shell: f[6]})
	}
	return out
}

func hasLoginShell(s string) bool {
	return s != "" && !strings.HasSuffix(s, "/nologin") && !strings.HasSuffix(s, "/false") && !strings.HasSuffix(s, "/sync") && !strings.HasSuffix(s, "/shutdown") && !strings.HasSuffix(s, "/halt")
}

func checkAccounts(e *Env) Result {
	var r Result
	users := parsePasswd(e.Text("/etc/passwd"))
	if len(users) == 0 {
		return Result{NotApplicable: "/etc/passwd not readable"}
	}

	var extraRoot []string
	for _, u := range users {
		if u.UID == 0 && u.Name != "root" {
			extraRoot = append(extraRoot, u.Name)
		}
	}
	if len(extraRoot) > 0 {
		r.add(Finding{ID: "accounts.extra-uid0", Check: "accounts", Severity: Critical,
			Title:    "Another account has full root power",
			What:     "These accounts have user id 0, the same as root: " + strings.Join(extraRoot, ", ") + ".",
			Why:      "An account with id 0 is root under another name. Attackers add one to keep access after you change the root password.",
			Fix:      []string{"# if you do not recognise it, treat the machine as compromised and rebuild it", "sudo usermod -u 1001 " + extraRoot[0] + "   # or: sudo userdel " + extraRoot[0]},
			Evidence: extraRoot, Count: len(extraRoot)})
	}

	if e.IsRoot() {
		var empty []string
		for _, l := range strings.Split(e.Text("/etc/shadow"), "\n") {
			if f := strings.Split(l, ":"); len(f) > 2 && f[1] == "" {
				empty = append(empty, f[0])
			}
		}
		if len(empty) > 0 {
			r.add(Finding{ID: "accounts.empty-password", Check: "accounts", Severity: Critical,
				Title:    "Some accounts have no password at all",
				What:     fmt.Sprintf("%d account(s) have an empty password field: %s.", len(empty), strings.Join(empty, ", ")),
				Why:      "Anyone on the machine (and anyone over SSH or a login prompt that allows it) can become these users without a password.",
				Fix:      []string{"sudo passwd -l " + empty[0] + "   # lock it; repeat for each name, or set a real password with: sudo passwd <name>"},
				Evidence: evidenceList(empty, 10), Count: len(empty)})
		}
		r.Findings = append(r.Findings, sudoersFindings(e)...)
	} else {
		r.skipRoot("accounts with an empty password (/etc/shadow)")
		r.skipRoot("sudo rules (/etc/sudoers)")
	}

	r.Findings = append(r.Findings, unusedAccounts(e, users)...)
	f, unreadable := authorizedKeysFindings(e, users)
	r.Findings = append(r.Findings, f...)
	if unreadable > 0 && !e.IsRoot() {
		r.Skipped = append(r.Skipped, Skip{fmt.Sprintf("SSH key files of %d other accounts", unreadable), "needs root"})
	}
	return r
}

var reNopasswd = regexp.MustCompile(`^(\S+)\s+\S+\s*=\s*(?:\([^)]*\)\s*)?(?:\w+:\s*)*NOPASSWD:\s*(.*)$`)

func sudoersFindings(e *Env) []Finding {
	files := []string{"/etc/sudoers"}
	if ents, err := e.ReadDir("/etc/sudoers.d"); err == nil {
		for _, d := range ents {
			if !strings.HasPrefix(d.Name(), ".") && !strings.HasSuffix(d.Name(), "~") {
				files = append(files, "/etc/sudoers.d/"+d.Name())
			}
		}
	}
	full, limited := map[string]bool{}, map[string]bool{}
	for _, p := range files {
		for _, l := range e.Lines(p) {
			m := reNopasswd.FindStringSubmatch(l)
			if m == nil || strings.HasPrefix(l, "Defaults") {
				continue
			}
			if strings.TrimSpace(m[2]) == "ALL" {
				full[m[1]] = true
			} else {
				limited[m[1]] = true
			}
		}
	}
	var out []Finding
	if len(full) > 0 {
		names := keys(full)
		out = append(out, Finding{ID: "accounts.sudo-nopasswd", Check: "accounts", Severity: Medium,
			Title:    "Some people can run anything as root without a password",
			What:     "sudo rules let these users or groups run every command as root without typing a password: " + strings.Join(names, ", ") + ".",
			Why:      "If one of these accounts (or its SSH key) is stolen, the attacker gets root immediately, with no second barrier.",
			Fix:      []string{"sudo visudo -f /etc/sudoers.d/<file>   # remove NOPASSWD: so the line ends with ALL", "# automation that needs it should be limited to the exact commands it runs"},
			Evidence: names, Count: len(names)})
	}
	if len(limited) > 0 {
		names := keys(limited)
		out = append(out, Finding{ID: "accounts.sudo-nopasswd-limited", Check: "accounts", Severity: Low,
			Title:    "Some sudo rules skip the password for specific commands",
			What:     "These users or groups can run listed commands as root without a password: " + strings.Join(names, ", ") + ".",
			Why:      "It is often fine for automation, but a command that can open a shell or edit files turns into full root.",
			Fix:      []string{"sudo visudo -f /etc/sudoers.d/<file>   # check that each listed command cannot start a shell or edit arbitrary files"},
			Evidence: names, Count: len(names)})
	}
	return out
}

func keys(m map[string]bool) []string {
	var o []string
	for k := range m {
		o = append(o, k)
	}
	sort.Strings(o)
	return o
}

// unusedAccounts uses lastlog: real people accounts (uid >= 1000) with a login shell that never logged in or not for 90 days.
func unusedAccounts(e *Env, users []passwdEntry) []Finding {
	out, err := e.Run("lastlog")
	if err != nil {
		return nil
	}
	last := map[string]time.Time{} // zero = never
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || f[0] == "Username" {
			continue
		}
		if strings.Contains(l, "Never logged in") {
			last[f[0]] = time.Time{}
		} else if m := reLastlogTime.FindString(l); m != "" {
			if t, err := time.Parse("Mon Jan _2 15:04:05 -0700 2006", strings.Join(strings.Fields(m), " ")); err == nil {
				last[f[0]] = t
			}
		}
	}
	var names []string
	for _, u := range users {
		if u.UID < 1000 || u.UID >= 60000 || !hasLoginShell(u.Shell) {
			continue
		}
		t, known := last[u.Name]
		if known && (t.IsZero() || e.Now.Sub(t) > 90*24*time.Hour) {
			names = append(names, u.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	return []Finding{{ID: "accounts.unused-login", Check: "accounts", Severity: Low,
		Title:    "Accounts that can log in but look unused",
		What:     fmt.Sprintf("%d account(s) have a login shell and have not logged in for 90 days (or never): %s.", len(names), strings.Join(evidenceList(names, 10), ", ")),
		Why:      "Forgotten accounts keep old passwords and keys alive. Nobody notices when they are used by someone else.",
		Fix:      []string{"sudo usermod -s /usr/sbin/nologin " + names[0] + "   # or: sudo passwd -l " + names[0] + "; remove with: sudo userdel -r " + names[0]},
		Evidence: evidenceList(names, 10), Count: len(names)}}
}

var reLastlogTime = regexp.MustCompile(`[A-Z][a-z]{2} +[A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d [+-]\d{4} \d{4}`)

const manyKeys = 5

func authorizedKeysFindings(e *Env, users []passwdEntry) (fs []Finding, unreadable int) {
	var loose, many []string
	for _, u := range users {
		if u.Home == "" || (u.UID != 0 && (u.UID < 1000 || !hasLoginShell(u.Shell))) {
			continue
		}
		dir, file := u.Home+"/.ssh", u.Home+"/.ssh/authorized_keys"
		di, err := e.Stat(dir)
		if err != nil {
			if os.IsPermission(err) {
				unreadable++
			}
			continue
		}
		if di.Mode().Perm()&0o022 != 0 {
			loose = append(loose, u.Name+" (.ssh folder)")
		}
		fi, err := e.Stat(file)
		if err != nil {
			if os.IsPermission(err) {
				unreadable++
			}
			continue
		}
		if fi.Mode().Perm()&0o022 != 0 {
			loose = append(loose, u.Name+" (authorized_keys)")
		}
		n := len(e.Lines(file))
		if n > manyKeys {
			many = append(many, fmt.Sprintf("%s: %d keys", u.Name, n))
		}
	}
	if len(loose) > 0 {
		fs = append(fs, Finding{ID: "accounts.ssh-perms", Check: "accounts", Severity: Medium,
			Title:    "SSH key files can be changed by other users",
			What:     "These files or folders are writable by their group or by everyone: " + strings.Join(evidenceList(loose, 10), ", ") + ".",
			Why:      "Whoever can write there can add their own key and log in as that user. (SSH usually refuses to use such files, which locks the real owner out.)",
			Fix:      []string{"chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys   # run as the account's owner, or: sudo chmod 700 /home/<user>/.ssh"},
			Evidence: evidenceList(loose, 10), Count: len(loose)})
	}
	if len(many) > 0 {
		fs = append(fs, Finding{ID: "accounts.many-ssh-keys", Check: "accounts", Severity: Low,
			Title:    "Some accounts trust many SSH keys",
			What:     fmt.Sprintf("These accounts have more than %d keys that can log in: %s.", manyKeys, strings.Join(evidenceList(many, 10), ", ")),
			Why:      "Every key is a way in. Keys of people who left or of old laptops tend to stay forever.",
			Fix:      []string{"# review each line's comment and remove keys you no longer recognise:", "nano ~/.ssh/authorized_keys"},
			Evidence: evidenceList(many, 10), Count: len(many)})
	}
	return fs, unreadable
}
