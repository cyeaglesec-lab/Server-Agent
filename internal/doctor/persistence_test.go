package doctor

import (
	"testing"
	"time"
)

const day = 24 * time.Hour

func TestPersistence(t *testing.T) {
	cases := []struct {
		name  string
		files []F
		want  []string
	}{
		{"quiet", []F{{P: "/etc/cron.d/backup", C: "0 3 * * * root /usr/local/bin/backup\n", Age: 90 * day}, {P: "/etc/systemd/system/app.service", C: "[Service]\nExecStart=/usr/bin/app\n", Age: 90 * day}}, nil},
		{"cron from tmp", []F{{P: "/etc/cron.d/x", C: "* * * * * root /tmp/.x/run.sh\n", Age: 90 * day}}, []string{"persistence.runs-from-tmp"}},
		{"unit from dev/shm", []F{{P: "/etc/systemd/system/m.service", C: "[Service]\nExecStart=/dev/shm/miner --pool x\n", Age: 90 * day}}, []string{"persistence.runs-from-tmp"}},
		{"recent cron", []F{{P: "/etc/cron.d/new", C: "0 * * * * root /usr/bin/true\n", Age: 1 * day}}, []string{"persistence.recent-change"}},
		{"enabled unit symlink is not an edit", []F{{P: "/etc/systemd/system/multi-user.target.wants/app.service", Link: "/lib/systemd/system/app.service"}, {P: "/etc/systemd/system/app.service", Link: "/lib/systemd/system/app.service"}}, nil},
		{"process from tmp", []F{{P: "/proc/50/exe", Link: "/tmp/payload"}, {P: "/proc/50/comm", C: "payload\n"}}, []string{"persistence.suspicious-process"}},
		{"deleted binary in tmp", []F{{P: "/proc/51/exe", Link: "/tmp/x (deleted)"}, {P: "/proc/51/comm", C: "x\n"}}, []string{"persistence.suspicious-process"}},
		{"memfd", []F{{P: "/proc/52/exe", Link: "/memfd:payload (deleted)"}}, []string{"persistence.suspicious-process"}},
		{"deleted after upgrade", []F{{P: "/proc/53/exe", Link: "/usr/sbin/sshd (deleted)"}, {P: "/proc/53/comm", C: "sshd\n"}}, []string{"persistence.needs-restart"}},
		{"normal process", []F{{P: "/proc/54/exe", Link: "/usr/sbin/sshd"}}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := checkPersistence(newEnv(t, 0, nil, c.files...))
			expect(t, r, c.want...)
			for _, f := range r.Findings {
				for _, ev := range f.Evidence {
					if len(ev) > 0 && ev[0] == '/' && f.ID != "x" {
						t.Errorf("evidence looks like a path: %q", ev)
					}
				}
			}
		})
	}
}
