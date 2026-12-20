package doctor

import "testing"

func TestLogging(t *testing.T) {
	sysd := F{P: "/run/systemd/system/"}
	cases := []struct {
		name  string
		cmds  fakeCmds
		files []F
		want  []string
	}{
		{"nothing at all", nil, nil, []string{"logging.not-persistent", "logging.no-auditd", "logging.no-time-sync"}},
		{"all healthy", fakeCmds{"systemctl is-active auditd": "active\n", "systemctl is-active chronyd": "active\n"}, []F{sysd}, nil},
		{"persistent journal and timesyncd", fakeCmds{"systemctl is-active systemd-timesyncd": "active\n"}, []F{sysd, {P: "/var/log/journal/"}}, []string{"logging.no-auditd"}},
		{"rsyslog process counts, no systemd", nil, []F{{P: "/proc/9/comm", C: "rsyslogd\n"}, {P: "/proc/10/comm", C: "chronyd\n"}}, []string{"logging.no-auditd"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			expect(t, checkLogging(newEnv(t, 1000, c.cmds, c.files...)), c.want...)
		})
	}
}
