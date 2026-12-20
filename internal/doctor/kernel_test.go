package doctor

import "testing"

func TestKernel(t *testing.T) {
	cases := []struct {
		name  string
		files []F
		want  map[string]Severity
	}{
		{"good", []F{{P: "/proc/sys/kernel/randomize_va_space", C: "2\n"}, {P: "/proc/sys/net/ipv4/conf/all/rp_filter", C: "2\n"}, {P: "/proc/sys/net/ipv4/ip_forward", C: "0\n"}, {P: "/proc/sys/fs/suid_dumpable", C: "0\n"}}, nil},
		{"aslr off", []F{{P: "/proc/sys/kernel/randomize_va_space", C: "0\n"}}, map[string]Severity{"kernel.aslr": High}},
		{"aslr partial", []F{{P: "/proc/sys/kernel/randomize_va_space", C: "1\n"}}, map[string]Severity{"kernel.aslr": Medium}},
		{"rp_filter off", []F{{P: "/proc/sys/net/ipv4/conf/all/rp_filter", C: "0\n"}}, map[string]Severity{"kernel.rp-filter": Low}},
		{"forwarding unexpected", []F{{P: "/proc/sys/net/ipv4/ip_forward", C: "1\n"}}, map[string]Severity{"kernel.ip-forward": Low}},
		{"forwarding with docker is fine", []F{{P: "/proc/sys/net/ipv4/ip_forward", C: "1\n"}, {P: "/etc/docker/daemon.json", C: "{}"}}, nil},
		{"suid dumpable", []F{{P: "/proc/sys/fs/suid_dumpable", C: "1\n"}}, map[string]Severity{"kernel.suid-dumpable": Medium}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := checkKernel(newEnv(t, 1000, nil, c.files...))
			var want []string
			for id, sev := range c.want {
				want = append(want, id)
				if sevOf(r, id) != sev {
					t.Errorf("%s: %v want %v", id, sevOf(r, id), sev)
				}
			}
			expect(t, r, want...)
		})
	}
}
