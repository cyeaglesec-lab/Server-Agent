package doctor

import (
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
)

const walkLimit = 200000

var webRoots = []string{"/var/www", "/srv/www", "/usr/share/nginx/html", "/usr/local/apache2/htdocs"}

// Setuid programs that ship with common distributions. Anything else outside tmp-like
// places is "unusual" (medium); anything in a writable or user place is high.
var knownSetuid = map[string]bool{
	"su": true, "sudo": true, "sudoedit": true, "passwd": true, "chsh": true, "chfn": true, "gpasswd": true, "newgrp": true,
	"mount": true, "umount": true, "ping": true, "ping6": true, "pkexec": true, "fusermount": true, "fusermount3": true,
	"ssh-keysign": true, "unix_chkpwd": true, "crontab": true, "at": true, "chage": true, "expiry": true, "newuidmap": true,
	"newgidmap": true, "mount.nfs": true, "umount.nfs": true, "pam_timestamp_check": true, "polkit-agent-helper-1": true,
	"dbus-daemon-launch-helper": true, "Xorg.wrap": true, "chromium-sandbox": true, "userhelper": true, "usernetctl": true,
	"unix_update": true, "mount.cifs": true, "staprun": true, "sg": true, "write": true, "wall": true, "ssh-agent": true,
	"mtr-packet": true, "traceroute6.iputils": true, "pppd": true, "snap-confine": true, "ksu": true, "Xorg": true, "lockdev": true,
}

var riskyPrefixes = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/var/www/", "/srv/", "/root/", "/run/user/"}

var suidRoots = []string{"/usr", "/bin", "/sbin", "/lib", "/opt", "/var", "/srv", "/home", "/tmp", "/dev/shm", "/root"}

func checkFiles(e *Env) Result {
	var r Result
	denied := 0

	// 1. world-writable in /etc
	var etc []string
	d, _ := e.Walk("/etc", walkLimit, func(p string, de fs.DirEntry) error {
		if worldWritable(de) {
			etc = append(etc, p)
		}
		return nil
	})
	denied += d
	if len(etc) > 0 {
		r.add(Finding{ID: "files.world-writable-etc", Check: "files", Severity: High,
			Title:    "Anyone on the machine can change system configuration",
			What:     fmt.Sprintf("Some files or folders under /etc can be written by every user (%d found).", len(etc)),
			Why:      "Any local user (or a hacked web app) can edit these and turn that into root access, for example by changing who may log in.",
			Fix:      []string{"sudo chmod o-w " + etc[0] + "   # repeat for each path listed, then find out how it got that way"},
			Evidence: evidenceList(etc, 10), Count: len(etc)})
	}

	// 2. world-writable in web roots (names relative to the root)
	var web []string
	for _, root := range webRoots {
		if !e.Exists(root) {
			continue
		}
		d, _ := e.Walk(root, walkLimit, func(p string, de fs.DirEntry) error {
			if worldWritable(de) {
				web = append(web, strings.TrimPrefix(p, path.Dir(root)+"/"))
			}
			return nil
		})
		denied += d
	}
	if len(web) > 0 {
		r.add(Finding{ID: "files.world-writable-web", Check: "files", Severity: Medium,
			Title:    "Website files can be changed by anyone on the machine",
			What:     fmt.Sprintf("Some files or folders in the web folders are writable by every user (%d found).", len(web)),
			Why:      "If any program on this server is hacked, the attacker can drop a web shell or change your pages. 777 is never the fix for a permissions error.",
			Fix:      []string{"sudo find /var/www -perm -o+w -not -type l -exec chmod o-w {} +", "# give the web server's user write access to only the folders it needs (uploads/cache)"},
			Evidence: evidenceList(web, 10), Count: len(web)})
	}

	// 3. SUID outside the known-good list
	var odd, risky []string
	for _, root := range suidRoots {
		d, _ := e.Walk(root, walkLimit, func(p string, de fs.DirEntry) error {
			if de.IsDir() && (p == "/var/lib/docker" || p == "/var/lib/containerd" || strings.HasPrefix(p, "/usr/share")) {
				return fs.SkipDir
			}
			if !de.Type().IsRegular() {
				return nil
			}
			info, err := de.Info()
			if err != nil || info.Mode()&fs.ModeSetuid == 0 {
				return nil
			}
			base := path.Base(p)
			switch {
			case hasAnyPrefix(p, riskyPrefixes):
				risky = append(risky, base)
			case !knownSetuid[base]:
				odd = append(odd, base)
			}
			return nil
		})
		denied += d
	}
	if len(risky) > 0 {
		r.add(Finding{ID: "files.suid-risky-place", Check: "files", Severity: High,
			Title:    "A program with root powers sits in a user or temporary folder",
			What:     fmt.Sprintf("Setuid files were found in places like /tmp, /home or /var/www (%d found): %s.", len(risky), strings.Join(evidenceList(risky, 5), ", ")),
			Why:      "A setuid file runs as its owner (often root) whoever starts it. In a writable folder this is a classic way to keep root access after a break-in.",
			Fix:      []string{"# find them: sudo find /tmp /var/tmp /dev/shm /home /var/www /srv -perm -4000 -type f", "sudo chmod u-s <file>   # then investigate how it got there"},
			Evidence: evidenceList(risky, 10), Count: len(risky)})
	}
	if len(odd) > 0 {
		r.add(Finding{ID: "files.suid-unusual", Check: "files", Severity: Medium,
			Title:    "Unusual programs run with root powers",
			What:     fmt.Sprintf("Some setuid programs are not on the list of common ones (%d found): %s.", len(odd), strings.Join(evidenceList(odd, 5), ", ")),
			Why:      "Each setuid program is a possible way for a normal user to become root. The usual ones are well tested; unusual ones are worth a look.",
			Fix:      []string{"# which package owns it? dpkg -S <path>   or   rpm -qf <path>", "sudo chmod u-s <path>   # if nothing needs it"},
			Evidence: evidenceList(odd, 10), Count: len(odd)})
	}

	// 4. .env files and private keys readable by others (stat only, never opened)
	groups := map[string][]string{}
	for _, root := range []string{"/home", "/opt", "/srv", "/var/www"} {
		d, _ := e.Walk(root, walkLimit, func(p string, de fs.DirEntry) error {
			if de.IsDir() {
				switch de.Name() {
				case "node_modules", ".git", ".cache", ".npm", "vendor":
					return fs.SkipDir
				}
				return nil
			}
			kind := secretKind(de.Name())
			if kind == "" || !de.Type().IsRegular() {
				return nil
			}
			if info, err := de.Info(); err == nil && info.Mode().Perm()&0o004 != 0 {
				groups[areaOf(p)] = append(groups[areaOf(p)], kind)
			}
			return nil
		})
		denied += d
	}
	if len(groups) > 0 {
		var ev []string
		total := 0
		for area, kinds := range groups {
			total += len(kinds)
			ev = append(ev, fmt.Sprintf("%s: %s", area, countKinds(kinds)))
		}
		r.add(Finding{ID: "files.secrets-readable", Check: "files", Severity: High,
			Title:    "Passwords and private keys can be read by other users",
			What:     fmt.Sprintf("Files that usually hold secrets (.env files, private keys) are readable by every user on the machine (%d found).", total),
			Why:      "A .env file holds database passwords and API keys; a private key is a login. Any other account or a hacked app can copy them. (File contents were not opened; only names and permissions.)",
			Fix:      []string{"sudo find /home /opt /srv /var/www \\( -name '.env' -o -name '.env.*' -o -name 'id_*' \\) -type f -not -name '*.pub' -not -name '*.example' -exec chmod o-rwx {} +", "# then change any secret that may already have leaked"},
			Evidence: evidenceList(ev, 10), Count: total})
	}
	if denied > 0 && !e.IsRoot() {
		r.Skipped = append(r.Skipped, Skip{fmt.Sprintf("folders of other users (%d could not be opened)", denied), "needs root"})
	}
	return r
}

func worldWritable(de fs.DirEntry) bool {
	info, err := de.Info()
	if err != nil || info.Mode()&fs.ModeSymlink != 0 || info.Mode().Perm()&0o002 == 0 {
		return false
	}
	if info.IsDir() {
		return info.Mode()&fs.ModeSticky == 0 // sticky + world-writable (like /tmp) is fine
	}
	return info.Mode().IsRegular()
}

func hasAnyPrefix(s string, ps []string) bool {
	for _, p := range ps {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func secretKind(name string) string {
	switch {
	case name == ".env" || (strings.HasPrefix(name, ".env.") && !strings.HasSuffix(name, ".example") && !strings.HasSuffix(name, ".sample") && !strings.HasSuffix(name, ".template")):
		return ".env file"
	case strings.HasPrefix(name, "id_") && !strings.HasSuffix(name, ".pub"):
		return "private key"
	case strings.HasSuffix(name, ".key") || strings.HasSuffix(name, ".pfx") || strings.HasSuffix(name, ".p12"):
		return "private key"
	}
	return ""
}

// areaOf is the first two path parts, e.g. /home/alice or /opt/myapp, never the file's own path.
func areaOf(p string) string {
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if len(parts) > 2 {
		parts = parts[:2]
	}
	return "/" + strings.Join(parts, "/")
}

func countKinds(kinds []string) string {
	c := map[string]int{}
	for _, k := range kinds {
		c[k]++
	}
	var out []string
	for k, n := range c {
		out = append(out, fmt.Sprintf("%d %s", n, k))
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}
