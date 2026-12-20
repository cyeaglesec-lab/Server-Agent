package doctor

import (
	"testing"
	"time"
)

const passwdBase = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/bash\n"

func TestAccounts(t *testing.T) {
	cases := []struct {
		name  string
		uid   int
		cmds  fakeCmds
		files []F
		want  []string
		skips int
	}{
		{"clean as root", 0, nil, []F{{P: "/etc/passwd", C: passwdBase}, {P: "/etc/shadow", C: "root:!:1:::::\nalice:$6$x:1:::::\n", M: 0o640}}, nil, 0},
		{"extra uid 0", 0, nil, []F{{P: "/etc/passwd", C: passwdBase + "toor:x:0:0::/root:/bin/sh\n"}}, []string{"accounts.extra-uid0"}, 0},
		{"empty hash, root", 0, nil, []F{{P: "/etc/passwd", C: passwdBase}, {P: "/etc/shadow", C: "root:!:1:::::\nalice::1:::::\n"}}, []string{"accounts.empty-password"}, 0},
		{"non-root skips shadow and sudoers", 1000, nil, []F{{P: "/etc/passwd", C: passwdBase}}, nil, 2},
		{"sudoers nopasswd", 0, nil, []F{{P: "/etc/passwd", C: passwdBase},
			{P: "/etc/sudoers", C: "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n"},
			{P: "/etc/sudoers.d/90-cloud", C: "ubuntu ALL=(ALL) NOPASSWD:ALL\ndeploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app\n"}},
			[]string{"accounts.sudo-nopasswd", "accounts.sudo-nopasswd-limited"}, 0},
		{"authorized_keys world writable and many", 0, nil, []F{{P: "/etc/passwd", C: passwdBase},
			{P: "/home/alice/.ssh/authorized_keys", C: "k1\nk2\nk3\nk4\nk5\nk6\n# comment\n", M: 0o666}},
			[]string{"accounts.ssh-perms", "accounts.many-ssh-keys"}, 0},
		{"unused login account", 1000, fakeCmds{"lastlog": "Username         Port     From             Latest\nroot                                **Never logged in**\nalice                               **Never logged in**\n"},
			[]F{{P: "/etc/passwd", C: passwdBase}}, []string{"accounts.unused-login"}, 2},
		{"old login is unused, recent is not", 1000, fakeCmds{"lastlog": "alice pts/0 10.0.0.1 Mon Jan  1 10:00:00 +0000 2024\n"},
			[]F{{P: "/etc/passwd", C: passwdBase}}, []string{"accounts.unused-login"}, 2},
		{"recent login", 1000, fakeCmds{"lastlog": "alice pts/0 10.0.0.1 " + time.Now().UTC().Format("Mon Jan _2 15:04:05 -0700 2006") + "\n"},
			[]F{{P: "/etc/passwd", C: passwdBase}}, nil, 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := checkAccounts(newEnv(t, c.uid, c.cmds, c.files...))
			expect(t, r, c.want...)
			if len(r.Skipped) != c.skips {
				t.Errorf("skips %+v, want %d", r.Skipped, c.skips)
			}
		})
	}
}
