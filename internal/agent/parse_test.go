package agent

import (
	"reflect"
	"testing"
	"time"
)

func TestParseSSH(t *testing.T) {
	cases := []struct {
		line string
		want Event
	}{
		{"Accepted publickey for deploy from 203.0.113.9 port 51234 ssh2: ED25519 SHA256:abc", Event{"outcome": "accepted", "method": "publickey", "user": "deploy", "userExists": true, "ip": "203.0.113.9"}},
		{"Accepted password for root from 2001:db8::1 port 22 ssh2", Event{"outcome": "accepted", "method": "password", "user": "root", "userExists": true, "ip": "2001:db8::1"}},
		{"Failed password for root from 198.51.100.7 port 4444 ssh2", Event{"outcome": "failed", "method": "password", "user": "root", "userExists": true, "ip": "198.51.100.7"}},
		{"Failed password for invalid user hunter2secret from 198.51.100.7 port 4444 ssh2", Event{"outcome": "failed", "method": "password", "user": "invalid", "userExists": false, "ip": "198.51.100.7"}},
		{"Failed keyboard-interactive/pam for invalid user admin from 198.51.100.7 port 1", Event{"outcome": "failed", "method": "keyboard-interactive", "user": "invalid", "userExists": false, "ip": "198.51.100.7"}},
		{"Failed gssapi-with-mic for bob from 10.0.0.1 port 9 ssh2", Event{"outcome": "failed", "method": "gssapi", "user": "bob", "userExists": true, "ip": "10.0.0.1"}},
		{"Accepted weirdmethod for bob from 10.0.0.1 port 9 ssh2", Event{"outcome": "accepted", "method": "other", "user": "bob", "userExists": true, "ip": "10.0.0.1"}},
		{"Invalid user admin from 198.51.100.7 port 4444", Event{"outcome": "failed", "method": "none", "user": "invalid", "userExists": false, "ip": "198.51.100.7"}},
		{"Connection closed by invalid user admin 198.51.100.7 port 4444 [preauth]", Event{"outcome": "failed", "method": "none", "user": "invalid", "userExists": false, "ip": "198.51.100.7"}},
		{"Disconnected from authenticating user bob 198.51.100.7 port 4444 [preauth]", Event{"outcome": "failed", "method": "none", "user": "bob", "userExists": true, "ip": "198.51.100.7"}},
		{"Disconnecting invalid user x 198.51.100.7 port 4444: Too many authentication failures [preauth]", Event{"outcome": "failed", "method": "none", "user": "invalid", "userExists": false, "ip": "198.51.100.7"}},
		{"error: maximum authentication attempts exceeded for invalid user x from 198.51.100.7 port 4444 ssh2 [preauth]", Event{"outcome": "failed", "method": "none", "user": "invalid", "userExists": false, "ip": "198.51.100.7"}},
		{"Failed publickey for bob from 198.51.100.7 port 4444 ssh2: ED25519 SHA256:abc", Event{"outcome": "failed", "method": "publickey", "user": "bob", "userExists": true, "ip": "198.51.100.7"}},
		{"Disconnected from user bob 10.0.0.1 port 22", nil},                    // normal end of a login, not a failure
		{"Connection closed by invalid user admin 198.51.100.7 port 4444", nil}, // no [preauth]
		{"Connection closed by 10.0.0.1 port 22", nil},
		{"pam_unix(sshd:session): session opened for user bob", nil},
	}
	for _, c := range cases {
		got, _, _, ok := parseSSH(c.line)
		if (c.want != nil) != ok || (ok && !reflect.DeepEqual(got, c.want)) {
			t.Errorf("%q: got %v %v, want %v", c.line, got, ok, c.want)
		}
	}
}

func TestInvalidUserNameNeverLeaves(t *testing.T) {
	e, _, _, _ := parseSSH("Failed password for invalid user Sup3rS3cret!pw from 1.2.3.4 port 1 ssh2")
	for _, v := range e {
		if s, ok := v.(string); ok && s == "Sup3rS3cret!pw" {
			t.Fatal("invalid user name leaked")
		}
	}
}

func TestParseSudo(t *testing.T) {
	cases := []struct {
		line string
		want Event
	}{
		{"alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update", Event{"outcome": "success", "user": "alice", "targetUser": "root", "command": "apt"}},
		{"   deploy : TTY=unknown ; PWD=/srv ; USER=postgres ; COMMAND=/bin/sh -c 'curl http://x/?token=SECRET'", Event{"outcome": "success", "user": "deploy", "targetUser": "postgres", "command": "sh"}},
		{"alice : PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id", Event{"outcome": "success", "user": "alice", "targetUser": "root", "command": "id"}},
		{"bob : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/ls", Event{"outcome": "failure", "user": "bob", "targetUser": "root", "command": "ls"}},
		{"bob : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/vi /etc/shadow", Event{"outcome": "failure", "user": "bob", "targetUser": "root", "command": "vi"}},
		{"pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)", nil},
	}
	for _, c := range cases {
		got, ok := parseSudo(c.line)
		if (c.want != nil) != ok || (ok && !reflect.DeepEqual(got, c.want)) {
			t.Errorf("%q: got %v %v, want %v", c.line, got, ok, c.want)
		}
	}
}

func TestSplitSyslog(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	cases := []struct{ line, prog, msg string }{
		{"Dec 20 14:50:42 web01 sshd[1234]: Accepted password for a from 1.1.1.1 port 1 ssh2", "sshd", "Accepted password for a from 1.1.1.1 port 1 ssh2"},
		{"2026-12-20T14:50:42.181234+00:00 web01 sshd-session[99]: Failed password for root from 2.2.2.2 port 5 ssh2", "sshd-session", "Failed password for root from 2.2.2.2 port 5 ssh2"},
		{"Dec 20 14:50:42 web01 sudo:    alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls", "sudo", "   alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls"},
		{"garbage", "", ""},
	}
	for _, c := range cases {
		p, m, ts := splitSyslog(c.line, now)
		if p != c.prog || m != c.msg {
			t.Errorf("%q: %q %q", c.line, p, m)
		}
		if c.prog != "" && c.line[0] == '2' && ts.Day() != 20 {
			t.Error("iso time not parsed")
		}
	}
}

func TestParseJournalJSON(t *testing.T) {
	l, ok := parseJournalJSON([]byte(`{"MESSAGE":"Failed password for root from 1.2.3.4 port 5 ssh2","SYSLOG_IDENTIFIER":"sshd","__REALTIME_TIMESTAMP":"1766242242181234"}`))
	if !ok || l.Prog != "sshd" || l.TS.UnixMicro() != 1766242242181234 {
		t.Fatalf("%+v %v", l, ok)
	}
	if _, ok := parseJournalJSON([]byte(`{"MESSAGE":[1,2,3],"SYSLOG_IDENTIFIER":"sshd"}`)); ok {
		t.Fatal("binary message must be ignored")
	}
}

func TestConfigFromEnv(t *testing.T) {
	key := "de_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v"
	if !KeyLooksRight(key) {
		t.Fatal("test key should match the documented shape")
	}
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	cases := []struct {
		name string
		m    map[string]string
		ok   bool
	}{
		{"minimal", map[string]string{"DARKEAGLE_API_KEY": key}, true},
		{"no key", map[string]string{}, false},
		{"wrong prefix", map[string]string{"DARKEAGLE_API_KEY": "sk_x"}, false},
		{"plain http to the internet", map[string]string{"DARKEAGLE_API_KEY": key, "DARKEAGLE_API_URL": "http://api.example.com"}, false},
		{"plain http to localhost", map[string]string{"DARKEAGLE_API_KEY": key, "DARKEAGLE_API_URL": "http://127.0.0.1:9000"}, true},
		{"collectors off", map[string]string{"DARKEAGLE_API_KEY": key, "DARKEAGLE_COLLECTORS": "all,-docker,-doctor"}, true},
		{"unknown collector", map[string]string{"DARKEAGLE_API_KEY": key, "DARKEAGLE_COLLECTORS": "nope"}, false},
		{"bad interval", map[string]string{"DARKEAGLE_API_KEY": key, "DARKEAGLE_DOCTOR_INTERVAL": "5s"}, false},
	}
	for _, c := range cases {
		cfg, err := ConfigFromEnv(env(c.m))
		if (err == nil) != c.ok {
			t.Errorf("%s: err=%v", c.name, err)
		}
		if c.name == "collectors off" && (cfg.Collectors["docker"] || cfg.Collectors["doctor"] || !cfg.Collectors["ssh"]) {
			t.Errorf("collector switches wrong: %v", cfg.Collectors)
		}
	}
}

// A key-only server logs several lines per attempt; each connection must count once.
func TestSSHDedup(t *testing.T) {
	count := func(lines ...string) (n int) {
		var d sshDedup
		now := time.Now()
		for _, l := range lines {
			if _, conn, kind, ok := parseSSH(l); ok && d.keep(conn, kind, now) {
				n++
			}
		}
		return
	}
	if n := count("Invalid user x from 1.1.1.1 port 5", "Connection closed by invalid user x 1.1.1.1 port 5 [preauth]"); n != 1 {
		t.Errorf("key-only invalid user: %d events, want 1", n)
	}
	if n := count("Invalid user x from 1.1.1.1 port 5", "Failed password for invalid user x from 1.1.1.1 port 5 ssh2", "Failed password for invalid user x from 1.1.1.1 port 5 ssh2", "Connection closed by invalid user x 1.1.1.1 port 5 [preauth]"); n != 2 {
		t.Errorf("two password guesses: %d events, want 2", n)
	}
	if n := count("Failed publickey for bob from 1.1.1.1 port 7 ssh2: ED25519 SHA256:a", "maximum authentication attempts exceeded for bob from 1.1.1.1 port 7 ssh2 [preauth]", "Disconnected from authenticating user bob 1.1.1.1 port 7 [preauth]"); n != 1 {
		t.Errorf("valid user, key rejected: %d events, want 1", n)
	}
	if n := count("Connection closed by invalid user x 1.1.1.1 port 5 [preauth]", "Connection closed by invalid user x 1.1.1.1 port 6 [preauth]"); n != 2 {
		t.Errorf("two connections: %d events, want 2", n)
	}
}
