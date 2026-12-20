package doctor

import (
	"strings"
	"testing"
)

const tcpHead = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

func tcpLine(i int, hexaddr string, port string, inode string) string {
	return "   " + string(rune('0'+i)) + ": " + hexaddr + ":" + port + " 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 " + inode + " 1 0000 100 0 0 10 0\n"
}

func TestNetwork(t *testing.T) {
	any4, lo4 := "00000000", "0100007F"
	any6, lo6 := strings.Repeat("0", 32), "00000000000000000000000001000000"
	cases := []struct {
		name  string
		tcp   string
		tcp6  string
		files []F
		want  map[string]Severity
	}{
		{"all local", tcpHead + tcpLine(1, lo4, "1538", "11") + tcpLine(2, lo4, "18EB", "12"), tcpHead + tcpLine(1, lo6, "1538", "13"), nil, map[string]Severity{}},
		{"ssh and web public are fine", tcpHead + tcpLine(1, any4, "0016", "11") + tcpLine(2, any4, "0050", "12"), "", nil, map[string]Severity{}},
		{"postgres public", tcpHead + tcpLine(1, any4, "1538", "11"), "", nil, map[string]Severity{"network.public-5432": High}},
		{"postgres on private ip only", tcpHead + tcpLine(1, "0A00000A", "1538", "11"), "", nil, map[string]Severity{}},
		{"mysql on ipv6 any", "", tcpHead + tcpLine(1, any6, "0CEA", "11"), nil, map[string]Severity{"network.public-3306": High}},
		{"redis public, no config: auth unknown", tcpHead + tcpLine(1, any4, "18EB", "11"), "", nil, map[string]Severity{"network.public-6379": High}},
		{"redis public, no password", tcpHead + tcpLine(1, any4, "18EB", "11"), "", []F{{P: "/etc/redis/redis.conf", C: "bind 0.0.0.0\nport 6379\n"}}, map[string]Severity{"network.public-6379": Critical}},
		{"redis public, requirepass", tcpHead + tcpLine(1, any4, "18EB", "11"), "", []F{{P: "/etc/redis/redis.conf", C: "requirepass hunter2\n"}}, map[string]Severity{"network.public-6379": High}},
		{"mongo public, auth enabled", tcpHead + tcpLine(1, any4, "6989", "11"), "", []F{{P: "/etc/mongod.conf", C: "security:\n  authorization: enabled\n"}}, map[string]Severity{"network.public-27017": High}},
		{"mongo public, no auth", tcpHead + tcpLine(1, any4, "6989", "11"), "", []F{{P: "/etc/mongod.conf", C: "net:\n  port: 27017\n"}}, map[string]Severity{"network.public-27017": Critical}},
		{"docker api", tcpHead + tcpLine(1, any4, "0947", "11"), "", nil, map[string]Severity{"network.public-2375": Critical}},
		{"not listening state", tcpHead + strings.Replace(tcpLine(1, any4, "1538", "11"), " 0A ", " 01 ", 1), "", nil, map[string]Severity{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			files := append([]F{{P: "/proc/net/tcp", C: c.tcp}, {P: "/proc/net/tcp6", C: c.tcp6}}, c.files...)
			r := checkNetwork(newEnv(t, 0, nil, files...))
			var want []string
			for id, sev := range c.want {
				want = append(want, id)
				if got := sevOf(r, id); got != sev {
					t.Errorf("%s severity %v, want %v", id, got, sev)
				}
			}
			expect(t, r, want...)
		})
	}
}

func TestNetworkNamesProcessAndSkipsWithoutRoot(t *testing.T) {
	files := []F{
		{P: "/proc/net/tcp", C: tcpHead + tcpLine(1, "00000000", "1538", "4242") + tcpLine(2, "00000000", "0CEA", "4343")},
		{P: "/proc/77/comm", C: "postgres\n"},
		{P: "/proc/77/fd/3", Link: "socket:[4242]"},
	}
	r := checkNetwork(newEnv(t, 1000, nil, files...))
	if len(r.Skipped) != 1 || r.Skipped[0].Reason != "needs root" {
		t.Fatalf("want one root skip, got %+v", r.Skipped)
	}
	for _, f := range r.Findings {
		if f.ID == "network.public-5432" && !strings.Contains(f.Evidence[0], "postgres") {
			t.Errorf("process name missing: %v", f.Evidence)
		}
		if f.ID == "network.public-3306" && !strings.Contains(f.Evidence[0], "unknown") {
			t.Errorf("want unknown program: %v", f.Evidence)
		}
	}
}
