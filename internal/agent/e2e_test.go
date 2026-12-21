package agent

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"darkeagle/test/mockingest"
)

const tcpHead = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

func tcpRow(port string, inode string) string {
	return "   0: 00000000:" + port + " 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 " + inode + " 1 0000 100 0 0 10 0\n"
}

func write(t *testing.T, p, c string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
		t.Fatal(err)
	}
}

func appendTo(t *testing.T, p, c string) {
	t.Helper()
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.WriteString(c)
}

// TestEndToEnd runs the whole daemon against fake host files and the mock ingest server.
func TestEndToEnd(t *testing.T) {
	srv := mockingest.New(testKey)
	defer srv.Close()
	root := t.TempDir()
	write(t, root+"/etc/os-release", "PRETTY_NAME=\"Test Linux\"\nID=debian\n")
	write(t, root+"/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
	write(t, root+"/etc/group", "root:x:0:\n")
	write(t, root+"/etc/shadow", "root:!:1:::::\n")
	write(t, root+"/proc/net/tcp", tcpHead+tcpRow("0016", "111"))
	write(t, root+"/proc/stat", "cpu  10 0 10 80 0 0 0 0 0 0\ncpu0 10 0 10 80 0 0 0 0 0 0\n")
	write(t, root+"/proc/meminfo", "MemTotal: 2048000 kB\nMemAvailable: 1024000 kB\n")
	write(t, root+"/proc/1/comm", "sshd\n")
	os.MkdirAll(root+"/proc/1/fd", 0o755)
	os.Symlink("socket:[111]", root+"/proc/1/fd/3")
	write(t, root+"/etc/cron.d/backup", "0 3 * * * root /usr/local/bin/backup\n")
	write(t, root+"/etc/systemd/system/app.service", "[Service]\nExecStart=/usr/bin/app\n")
	authLog := filepath.Join(root, "auth.log")
	write(t, authLog, "Dec 20 10:00:00 web sshd[1]: Accepted password for old from 1.1.1.1 port 1 ssh2\n") // before start: ignored

	// fake Docker API on a unix socket
	sock := root + "/d.sock" // inside the fake root, so cfg.Root + "/d.sock" finds it
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("no unix sockets here:", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `[{"Id":"c1"}]`) })
	mux.HandleFunc("/containers/c1/json", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"Name":"/db","Config":{"Image":"postgres:16","Env":["POSTGRES_PASSWORD=hunter2"]},"HostConfig":{"Privileged":true,"NetworkMode":"host"},"NetworkSettings":{"Ports":{"5432/tcp":[{"HostIp":"0.0.0.0","HostPort":"5432"}]}}}`)
	})
	go http.Serve(l, mux)
	defer l.Close()

	cfg, err := ConfigFromEnv(func(k string) string {
		return map[string]string{"DARKEAGLE_API_KEY": testKey, "DARKEAGLE_API_URL": srv.URL, "DARKEAGLE_SERVICE": "web01",
			"DARKEAGLE_AUTH_LOG": authLog, "DARKEAGLE_STATUS_FILE": root + "/status.json"}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg.RunCmd = func(string, ...string) (string, error) { return "", os.ErrNotExist } // hermetic: no real apt/systemctl/sshd
	write(t, root+"/etc/ssh/sshd_config", "PermitRootLogin no\n")
	cfg.StateDir = t.TempDir()
	cfg.Root, cfg.Poll, cfg.SendEvery, cfg.DockerSock = root, 40*time.Millisecond, 40*time.Millisecond, "/d.sock"

	t.Cleanup(func() {
		if t.Failed() {
			counts := map[any]int{}
			for _, e := range srv.Events() {
				counts[e["type"]]++
			}
			t.Logf("events by type: %v; schema errors: %v", counts, srv.Errors())
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { Run(ctx, cfg, "0.0.0-test", t.Logf); close(done) }()

	waitFor(t, "initial port and container", func() bool {
		return len(srv.OfType("host.port_listen")) >= 1 && len(srv.OfType("host.container_start")) >= 1 && len(srv.OfType("host.doctor_result")) >= 1
	})
	time.Sleep(200 * time.Millisecond) // let every baseline scan finish before we change things

	appendTo(t, authLog, strings.Join([]string{
		"Dec 20 10:01:00 web sshd[2]: Failed password for invalid user Sup3rSecret from 198.51.100.7 port 4000 ssh2",
		"Dec 20 10:01:01 web sshd[2]: Failed password for root from 198.51.100.7 port 4001 ssh2",
		"Dec 20 10:01:01 web sshd[3]: Invalid user ghost from 198.51.100.9 port 4100", // key-only server: two lines, one attempt
		"Dec 20 10:01:01 web sshd[3]: Connection closed by invalid user ghost 198.51.100.9 port 4100 [preauth]",
		"Dec 20 10:01:02 web sshd[2]: Accepted publickey for deploy from 198.51.100.7 port 4002 ssh2: ED25519 SHA256:xyz",
		"Dec 20 10:02:00 web sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow",
		"Dec 20 10:03:00 web CRON[9]: nothing to see here",
		"",
	}, "\n"))
	write(t, root+"/etc/ssh/sshd_config", "PermitRootLogin yes\n") // file integrity
	appendTo(t, root+"/etc/passwd", "toor:x:0:0::/root:/bin/sh\n")
	time.Sleep(10 * time.Millisecond)
	os.Chtimes(root+"/etc/shadow", time.Now().Add(time.Hour), time.Now().Add(time.Hour)) // same size, new time
	write(t, root+"/proc/net/tcp", tcpHead+tcpRow("0016", "111")+tcpRow("18EB", "222"))
	write(t, root+"/proc/2/comm", "redis-server\n")
	os.MkdirAll(root+"/proc/2/fd", 0o755)
	os.Symlink("socket:[222]", root+"/proc/2/fd/3")
	write(t, root+"/etc/cron.d/evil", "* * * * * root /tmp/x\n")
	write(t, root+"/etc/systemd/system/miner.service", "[Service]\nExecStart=/tmp/m\n")

	waitFor(t, "all live events", func() bool {
		return len(srv.OfType("host.ssh_auth")) == 4 && len(srv.OfType("host.heartbeat")) >= 1 && len(srv.OfType("host.metrics")) >= 1 && len(srv.OfType("host.file_changed")) == 1 && len(srv.OfType("host.sudo")) == 1 && len(srv.OfType("host.account_change")) >= 2 &&
			len(srv.OfType("host.persistence_change")) >= 2 && portSeen(srv, 6379)
	})
	cancel()
	<-done

	if errs := srv.Errors(); len(errs) > 0 {
		t.Fatalf("schema violations: %v", errs)
	}
	// content checks
	ssh := srv.OfType("host.ssh_auth")
	if ssh[0]["user"] != "invalid" || ssh[0]["userExists"] != false || ssh[1]["user"] != "root" || ssh[2]["method"] != "none" || ssh[2]["user"] != "invalid" || ssh[3]["outcome"] != "accepted" {
		t.Errorf("ssh events: %v", ssh)
	}
	if f := srv.OfType("host.file_changed")[0]; f["path"] != "/etc/ssh/sshd_config" || f["change"] != "modified" {
		t.Errorf("file_changed: %v", f)
	}
	if hb := srv.OfType("host.heartbeat")[0]; hb["fail2ban"] != "missing" || hb["sshdJail"] != nil {
		t.Errorf("heartbeat: %v", hb)
	}
	if s := srv.OfType("host.sudo")[0]; s["command"] != "cat" || s["user"] != "deploy" {
		t.Errorf("sudo: %v", s)
	}
	changes := fmt.Sprint(srv.OfType("host.account_change"))
	if !strings.Contains(changes, "passwd") || !strings.Contains(changes, "added") || !strings.Contains(changes, "shadow") {
		t.Errorf("account changes: %s", changes)
	}
	if c := srv.OfType("host.container_start")[0]; c["privileged"] != true || c["hostNetwork"] != true || c["initial"] != true {
		t.Errorf("container: %v", c)
	}
	var live []map[string]any
	for _, e := range srv.OfType("host.port_listen") {
		if e["initial"] == false {
			live = append(live, e)
		}
	}
	if len(live) != 1 || live[0]["process"] != "redis-server" || live[0]["scope"] != "all" {
		t.Errorf("live ports: %v", live)
	}
	// nothing sensitive anywhere in what was sent
	all := fmt.Sprint(srv.Events())
	for _, secret := range []string{"Sup3rSecret", "hunter2", "shadow\"", "/etc/shadow", "old"} {
		if strings.Contains(all, secret) && secret != "old" {
			t.Errorf("%q leaked into events", secret)
		}
	}
	if strings.Contains(all, "user:old") || strings.Contains(all, "user old") {
		t.Error("a line from before the agent started was sent")
	}
	if b := srv.Batches(); b[0].Service != "web01" || b[0].Host["name"] == nil {
		t.Errorf("batch meta: %+v", b[0])
	}
	if _, err := os.Stat(root + "/status.json"); err != nil {
		t.Errorf("status file missing: %v", err)
	}
}

func portSeen(srv *mockingest.Server, port float64) bool {
	for _, e := range srv.OfType("host.port_listen") {
		if e["port"] == port && e["initial"] == false {
			return true
		}
	}
	return false
}
