package doctor

import "testing"

func TestFirewall(t *testing.T) {
	cases := []struct {
		name  string
		uid   int
		cmds  fakeCmds
		files []F
		want  []string
		skip  bool
	}{
		{"ufw on", 1000, nil, []F{{P: "/etc/ufw/ufw.conf", C: "ENABLED=yes\n"}}, nil, false},
		{"ufw off as root", 0, nil, []F{{P: "/etc/ufw/ufw.conf", C: "ENABLED=no\n"}}, []string{"firewall.none"}, false},
		{"firewalld running", 1000, fakeCmds{"systemctl is-active firewalld": "active\n"}, []F{{P: "/run/systemd/system/"}}, nil, false},
		{"iptables rules as root", 0, fakeCmds{"iptables -S": "-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n"}, nil, nil, false},
		{"iptables empty as root", 0, fakeCmds{"iptables -S": "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n"}, nil, []string{"firewall.none"}, false},
		{"unknown as non-root is skipped, not reported", 1000, nil, nil, nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := checkFirewall(newEnv(t, c.uid, c.cmds, c.files...))
			expect(t, r, c.want...)
			if c.skip != (len(r.Skipped) > 0) {
				t.Errorf("skipped=%v", r.Skipped)
			}
		})
	}
}
