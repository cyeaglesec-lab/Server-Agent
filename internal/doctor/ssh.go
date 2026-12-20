package doctor

import (
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

func checkSSH(e *Env) Result {
	cfg, ok := sshEffective(e)
	if !ok {
		return Result{NotApplicable: "no SSH server found"}
	}
	var r Result
	get := func(k, def string) string {
		if v, ok := cfg[k]; ok {
			return strings.ToLower(v)
		}
		return def
	}
	restart := "sudo systemctl reload sshd 2>/dev/null || sudo systemctl reload ssh"
	test := "sudo sshd -t   # checks the file before you reload"
	drop := func(line string) string {
		return "echo '" + line + "' | sudo tee -a /etc/ssh/sshd_config.d/00-darkeagle.conf >/dev/null"
	}
	if get("permitrootlogin", "prohibit-password") == "yes" {
		r.add(Finding{ID: "ssh.root-login", Check: "ssh", Severity: High,
			Title: "Root can log in over SSH with a password",
			What:  "The SSH server accepts logins for the root account using a password.",
			Why:   "Every bot on the internet tries 'root' first. If the password is ever guessed or reused, the attacker owns the whole machine at once.",
			Fix:   []string{drop("PermitRootLogin prohibit-password"), test, restart}})
	}
	if get("passwordauthentication", "yes") == "yes" {
		r.add(Finding{ID: "ssh.password-auth", Check: "ssh", Severity: Medium,
			Title: "SSH accepts passwords",
			What:  "People can log in with a password instead of only an SSH key.",
			Why:   "Passwords can be guessed, leaked or reused. Keys cannot be guessed from the outside. Password logins are what brute-force attacks aim at.",
			Fix:   []string{"# make sure your own SSH key works first, in a second terminal", drop("PasswordAuthentication no"), test, restart}})
	}
	if get("permitemptypasswords", "no") == "yes" {
		r.add(Finding{ID: "ssh.empty-passwords", Check: "ssh", Severity: Critical,
			Title: "SSH allows accounts with an empty password",
			What:  "The SSH server lets a user log in when their password is blank.",
			Why:   "Anyone who knows or guesses a user name can walk straight in without a password.",
			Fix:   []string{drop("PermitEmptyPasswords no"), test, restart}})
	}
	if get("protocol", "2") != "2" {
		r.add(Finding{ID: "ssh.protocol-1", Check: "ssh", Severity: High,
			Title: "SSH is allowed to use the old protocol 1",
			What:  "The configuration lists SSH protocol 1, which has been broken for years.",
			Why:   "Traffic using it can be read or changed by someone on the network path.",
			Fix:   []string{"sudo sed -i 's/^\\s*Protocol.*/Protocol 2/' /etc/ssh/sshd_config", test, restart}})
	}
	if weak := weakSSHAlgos(cfg); len(weak) > 0 {
		r.add(Finding{ID: "ssh.weak-crypto", Check: "ssh", Severity: Medium,
			Title:    "SSH offers old, weak encryption choices",
			What:     "The SSH server still offers algorithms that are considered weak.",
			Why:      "A client or an attacker in the middle can pick a weak option and make the connection easier to break.",
			Fix:      []string{"# remove explicit Ciphers / MACs / KexAlgorithms lines so the modern defaults apply, or drop the weak ones", test, restart},
			Evidence: evidenceList(weak, 10), Count: len(weak)})
	}
	if get("x11forwarding", "no") == "yes" {
		r.add(Finding{ID: "ssh.x11-forwarding", Check: "ssh", Severity: Low,
			Title: "SSH forwards graphical (X11) sessions",
			What:  "X11 forwarding is switched on, though servers rarely need it.",
			Why:   "It widens what a logged-in user, or a malicious client, can reach on the server's display system.",
			Fix:   []string{drop("X11Forwarding no"), test, restart}})
	}
	if n, err := strconv.Atoi(get("maxauthtries", "6")); err == nil && n > 6 {
		r.add(Finding{ID: "ssh.max-auth-tries", Check: "ssh", Severity: Low,
			Title: "SSH allows many password tries per connection",
			What:  "MaxAuthTries is " + strconv.Itoa(n) + " (the default is 6).",
			Why:   "More tries per connection means brute-force attempts go faster.",
			Fix:   []string{drop("MaxAuthTries 3"), test, restart}})
	}
	return r
}

// sshEffective returns lower-cased keyword -> value. sshd -T works as root; otherwise we parse files.
func sshEffective(e *Env) (map[string]string, bool) {
	if e.IsRoot() {
		if out, err := e.Run("sshd", "-T"); err == nil && strings.Contains(out, "\n") {
			m := map[string]string{}
			for _, l := range strings.Split(out, "\n") {
				if k, v, ok := strings.Cut(strings.TrimSpace(l), " "); ok {
					m[strings.ToLower(k)] = v
				}
			}
			return m, true
		}
	}
	if !e.Exists("/etc/ssh/sshd_config") {
		return nil, false
	}
	m := map[string]string{}
	parseSSHFile(e, "/etc/ssh/sshd_config", m, 0)
	return m, true
}

// parseSSHFile follows sshd's rules: first value wins, Include is expanded in place,
// and global settings end at the first Match line.
func parseSSHFile(e *Env, path string, m map[string]string, depth int) (stop bool) {
	if depth > 5 {
		return false
	}
	for _, l := range e.Lines(path) {
		k, v, ok := strings.Cut(strings.NewReplacer("=", " ", "\t", " ").Replace(l), " ")
		if !ok {
			continue
		}
		k, v = strings.ToLower(k), strings.TrimSpace(v)
		switch k {
		case "match":
			return true
		case "include":
			for _, pat := range strings.Fields(v) {
				if !strings.HasPrefix(pat, "/") {
					pat = "/etc/ssh/" + pat
				}
				files, _ := filepath.Glob(e.path(pat))
				sort.Strings(files)
				for _, f := range files {
					if parseSSHFile(e, strings.TrimPrefix(f, e.Root), m, depth+1) {
						return true
					}
				}
			}
		default:
			if _, seen := m[k]; !seen {
				m[k] = strings.Trim(v, `"`)
			}
		}
	}
	return false
}

var weakAlgoMarkers = []string{"3des", "arcfour", "blowfish", "cast128", "-cbc", "hmac-md5", "hmac-sha1-96",
	"diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "umac-64@", "rijndael"}

func weakSSHAlgos(m map[string]string) []string {
	var out []string
	for _, key := range []string{"ciphers", "macs", "kexalgorithms"} {
		v := m[key]
		if strings.HasPrefix(v, "-") {
			continue // a removal list
		}
		for _, a := range strings.Split(strings.TrimLeft(v, "+^"), ",") {
			a = strings.ToLower(strings.TrimSpace(a))
			for _, w := range weakAlgoMarkers {
				if a != "" && strings.Contains(a, w) {
					out = append(out, a)
					break
				}
			}
		}
	}
	return out
}
