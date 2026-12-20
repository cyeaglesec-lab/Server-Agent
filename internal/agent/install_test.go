package agent

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

type recorder struct {
	calls []string
	fail  map[string]bool
}

func (r *recorder) run(name string, args ...string) (string, error) {
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	r.calls = append(r.calls, line)
	for k := range r.fail {
		if strings.HasPrefix(line, k) {
			return "", os.ErrNotExist
		}
	}
	return "", nil
}

func fakeRoot(t *testing.T) (Sys, *recorder, *bytes.Buffer) {
	root := t.TempDir()
	os.MkdirAll(root+"/etc", 0o755)
	os.MkdirAll(root+"/usr/sbin", 0o755)
	os.WriteFile(root+"/etc/group", []byte("root:x:0:\nadm:x:4:\nsystemd-journal:x:101:\n"), 0o644)
	os.WriteFile(root+"/usr/sbin/nologin", nil, 0o755)
	exe := root + "/tmp-build-darkeagle"
	os.WriteFile(exe, []byte("binary"), 0o755)
	r := &recorder{fail: map[string]bool{"id -u": true}}
	out := &bytes.Buffer{}
	return Sys{Root: root, UID: 0, Exe: exe, Run: r.run, Out: out}, r, out
}

func TestInstallThenUninstall(t *testing.T) {
	s, r, _ := fakeRoot(t)
	if err := Install(context.Background(), s, InstallOpts{Key: testKey, URL: "http://127.0.0.1:1", Service: "api", SkipCheck: true}); err != nil {
		t.Fatal(err)
	}
	// env file: root only, has the key, and the key is nowhere else
	st, err := os.Stat(s.Root + EnvFile)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("env file: %v %v", st, err)
	}
	env, _ := os.ReadFile(s.Root + EnvFile)
	if !strings.Contains(string(env), "DARKEAGLE_API_KEY="+testKey) || !strings.Contains(string(env), "DARKEAGLE_SERVICE=api") {
		t.Errorf("env: %s", env)
	}
	unit, _ := os.ReadFile(s.Root + UnitPath)
	for _, want := range []string{"NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=read-only", "PrivateTmp=yes", "CapabilityBoundingSet=\n",
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX", "MemoryMax=64M", "User=darkeagle-agent", "EnvironmentFile=/etc/darkeagle/agent.env"} {
		if !strings.Contains(string(unit), want) {
			t.Errorf("unit lacks %q", want)
		}
	}
	if strings.Contains(string(unit), testKey) || strings.Contains(string(unit), "User=root") {
		t.Error("unit must not hold the key or run as root")
	}
	if b, _ := os.ReadFile(s.Root + BinaryPath); string(b) != "binary" {
		t.Error("binary not installed")
	}
	all := strings.Join(r.calls, "\n")
	for _, want := range []string{"useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin -G adm,systemd-journal darkeagle-agent", "systemctl daemon-reload", "systemctl enable darkeagle-agent.service", "systemctl restart darkeagle-agent.service"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing command %q in\n%s", want, all)
		}
	}
	if strings.Contains(all, "docker") || strings.Contains(all, "-G root") {
		t.Error("the user must not be added to docker or root groups")
	}

	r.calls = nil
	if err := Uninstall(s); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{EnvFile, UnitPath, ManifestRel, BinaryPath, "/etc/darkeagle"} {
		if _, err := os.Stat(s.Root + p); err == nil {
			t.Errorf("%s still exists after uninstall", p)
		}
	}
	all = strings.Join(r.calls, "\n")
	if !strings.Contains(all, "userdel darkeagle-agent") || !strings.Contains(all, "systemctl disable --now darkeagle-agent.service") {
		t.Errorf("uninstall commands:\n%s", all)
	}
}

func TestUninstallKeepsWhatItDidNotCreate(t *testing.T) {
	s, r, _ := fakeRoot(t)
	r.fail = map[string]bool{} // the user already exists
	os.MkdirAll(s.Root+"/usr/local/bin", 0o755)
	os.WriteFile(s.Root+BinaryPath, []byte("doctor-only install"), 0o755)
	if err := Install(context.Background(), s, InstallOpts{Key: testKey, SkipCheck: true}); err != nil {
		t.Fatal(err)
	}
	Uninstall(s)
	if _, err := os.Stat(s.Root + BinaryPath); err != nil {
		t.Error("a binary that was there before must stay")
	}
	if strings.Contains(strings.Join(r.calls, "\n"), "userdel") {
		t.Error("a user that was there before must stay")
	}
}

func TestInstallRefusals(t *testing.T) {
	s, _, _ := fakeRoot(t)
	s.UID = 1000
	if err := Install(context.Background(), s, InstallOpts{Key: testKey}); err == nil || !strings.Contains(err.Error(), "root") {
		t.Errorf("non-root: %v", err)
	}
	s.UID = 0
	if err := Install(context.Background(), s, InstallOpts{Key: "sk_nope"}); err == nil {
		t.Error("bad key accepted")
	}
	s.Run = (&recorder{fail: map[string]bool{"systemctl": true}}).run
	if err := Install(context.Background(), s, InstallOpts{Key: testKey}); err == nil || !strings.Contains(err.Error(), "systemd") {
		t.Errorf("no systemd: %v", err)
	}
}

func TestReinstallKeepsOtherSettings(t *testing.T) {
	s, _, _ := fakeRoot(t)
	Install(context.Background(), s, InstallOpts{Key: testKey, SkipCheck: true})
	os.WriteFile(s.Root+EnvFile, []byte("DARKEAGLE_API_KEY=old\nDARKEAGLE_COLLECTORS=all,-docker,-sudo\n"), 0o600)
	Install(context.Background(), s, InstallOpts{Key: testKey, SkipCheck: true})
	env, _ := os.ReadFile(s.Root + EnvFile)
	if !strings.Contains(string(env), "DARKEAGLE_COLLECTORS=all,-docker,-sudo") || strings.Contains(string(env), "=old") {
		t.Errorf("env: %s", env)
	}
}

func TestRefreshUnit(t *testing.T) {
	s, r, _ := fakeRoot(t)
	if err := RefreshUnit(s); err != nil || len(r.calls) != 0 { // never installed: nothing to do
		t.Fatalf("err %v calls %v", err, r.calls)
	}
	os.MkdirAll(s.Root+"/etc/systemd/system", 0o755)
	os.WriteFile(s.Root+UnitPath, []byte("[Service]\nold unit from v0.1.1\n"), 0o644)
	if err := RefreshUnit(s); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(s.Root + UnitPath); string(b) != unitText || !strings.Contains(string(b), "StateDirectory=darkeagle-agent") {
		t.Error("unit not rewritten")
	}
	if strings.Join(r.calls, "|") != "systemctl daemon-reload" {
		t.Errorf("calls: %v", r.calls)
	}
	r.calls = nil
	RefreshUnit(s) // already current: no reload
	if len(r.calls) != 0 {
		t.Errorf("reloaded an unchanged unit: %v", r.calls)
	}
	s.UID = 1000
	if RefreshUnit(s) == nil {
		t.Error("refresh without root must fail")
	}
}
