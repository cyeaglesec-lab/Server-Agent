package doctor

import (
	"os"
	"strings"
	"testing"
)

func TestFiles(t *testing.T) {
	suid := os.ModeSetuid | 0o755
	cases := []struct {
		name  string
		files []F
		want  []string
	}{
		{"clean", []F{{P: "/etc/passwd"}, {P: "/usr/bin/sudo", M: suid}, {P: "/tmp/", M: os.ModeSticky | 0o777}, {P: "/home/a/.env", M: 0o600}}, nil},
		{"world-writable etc file", []F{{P: "/etc/cron.d/job", M: 0o666}, {P: "/etc/ok", M: 0o644}}, []string{"files.world-writable-etc"}},
		{"world-writable symlink ignored", []F{{P: "/etc/link", Link: "/nonexistent"}}, nil},
		{"web root 777", []F{{P: "/var/www/html/index.php", M: 0o666}}, []string{"files.world-writable-web"}},
		{"unusual suid", []F{{P: "/usr/local/bin/rootme", M: suid}}, []string{"files.suid-unusual"}},
		{"suid in /tmp", []F{{P: "/tmp/sh", M: suid}}, []string{"files.suid-risky-place"}},
		{"env readable", []F{{P: "/srv/app/.env", C: "SECRET=x", M: 0o644}, {P: "/home/alice/.ssh/id_ed25519", M: 0o644}, {P: "/home/alice/.ssh/id_ed25519.pub", M: 0o644}, {P: "/srv/app/.env.example"}}, []string{"files.secrets-readable"}},
		{"env private is fine", []F{{P: "/srv/app/.env", M: 0o600}}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := checkFiles(newEnv(t, 0, nil, c.files...))
			expect(t, r, c.want...)
		})
	}
}

func TestFilesNeverRevealSecrets(t *testing.T) {
	r := checkFiles(newEnv(t, 0, nil, F{P: "/home/alice/projects/shop/.env", C: "DB_PASSWORD=supersecret", M: 0o644}))
	for _, f := range r.Findings {
		all := strings.Join(append(f.Evidence, f.What, f.Why), " ")
		if strings.Contains(all, "supersecret") || strings.Contains(all, "projects/shop") {
			t.Fatalf("leaks a secret or a deep path: %q", all)
		}
	}
	if !has(r, "files.secrets-readable") {
		t.Fatal("expected a finding")
	}
}
