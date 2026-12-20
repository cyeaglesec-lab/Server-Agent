package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	UserName    = "darkeagle-agent"
	UnitName    = "darkeagle-agent.service"
	BinaryPath  = "/usr/local/bin/darkeagle"
	UnitPath    = "/etc/systemd/system/" + UnitName
	ManifestRel = "/etc/darkeagle/install.json"
	StatusPath  = "/run/darkeagle-agent/status.json"
	StateDir    = "/var/lib/darkeagle-agent"
)

// The unit. The daemon reads only environment variables: systemd loads the root-only env file
// as root, so the unprivileged user never needs to read it.
const unitText = `[Unit]
Description=Dark Eagle host agent
Documentation=https://dark.cyeagle.io
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=` + UserName + `
Group=` + UserName + `
EnvironmentFile=` + EnvFile + `
Environment=DARKEAGLE_STATUS_FILE=` + StatusPath + `
ExecStart=` + BinaryPath + ` agent run
Restart=always
RestartSec=5
RuntimeDirectory=darkeagle-agent
RuntimeDirectoryMode=0755
StateDirectory=darkeagle-agent
StateDirectoryMode=0700

# Hardening: outbound HTTPS only, read-only on the host, no privileges.
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
MemoryMax=64M
TasksMax=64

[Install]
WantedBy=multi-user.target
`

// Sys is everything the installer touches, so tests can run it against a temp dir and fake commands.
type Sys struct {
	Root string // filesystem prefix ("" on a real host)
	UID  int
	Exe  string // path of the running binary
	Run  func(name string, args ...string) (string, error)
	Out  io.Writer
}

type manifest struct {
	UserCreated   bool `json:"userCreated"`
	BinaryCreated bool `json:"binaryCreated"`
}

type InstallOpts struct {
	Key, URL, Service string
	SkipCheck         bool // tests
}

func (s Sys) p(path string) string { return filepath.Join(s.Root, path) }

func (s Sys) say(f string, a ...any) { fmt.Fprintf(s.Out, f+"\n", a...) }

func Install(ctx context.Context, s Sys, o InstallOpts) error {
	if s.UID != 0 {
		return errors.New("installing needs root. Run it again with sudo")
	}
	if !strings.HasPrefix(o.Key, "de_") {
		return errors.New("that does not look like a Dark Eagle API key (keys start with de_). Create one on the API keys page in the portal")
	}
	if !KeyLooksRight(o.Key) {
		s.say("Note: the key has an unusual length (expected de_ plus 43 characters). Continuing; the connection check below will tell.")
	}
	if _, err := s.Run("systemctl", "--version"); err != nil {
		return errors.New("systemd was not found. The agent needs systemd to run as a service; on other setups run `darkeagle agent run` under your own supervisor with the DARKEAGLE_* variables set")
	}
	var mf manifest
	if b, err := os.ReadFile(s.p(ManifestRel)); err == nil {
		json.Unmarshal(b, &mf)
	}

	// 1. the binary, at a stable path
	if self, _ := filepath.EvalSymlinks(s.Exe); self != s.p(BinaryPath) {
		_, existed := os.Stat(s.p(BinaryPath))
		if err := copyFile(s.Exe, s.p(BinaryPath), 0o755); err != nil {
			return fmt.Errorf("could not copy the program to %s: %w", BinaryPath, err)
		}
		mf.BinaryCreated = mf.BinaryCreated || existed != nil
		s.say("Installed the program to %s", BinaryPath)
	}

	// 2. the unprivileged user
	if _, err := s.Run("id", "-u", UserName); err != nil {
		args := []string{"--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", s.nologin()}
		if g := s.existingGroups("adm", "systemd-journal"); len(g) > 0 {
			args = append(args, "-G", strings.Join(g, ","))
		}
		if out, err := s.Run("useradd", append(args, UserName)...); err != nil {
			return fmt.Errorf("could not create the %s user: %v %s", UserName, err, strings.TrimSpace(out))
		}
		mf.UserCreated = true
		s.say("Created the unprivileged user %s", UserName)
	} else if g := s.existingGroups("adm", "systemd-journal"); len(g) > 0 {
		s.Run("usermod", "-aG", strings.Join(g, ","), UserName)
	}

	// 3. config, root only
	if err := os.MkdirAll(s.p("/etc/darkeagle"), 0o755); err != nil {
		return err
	}
	if err := writeEnv(s.p(EnvFile), o); err != nil {
		return err
	}
	s.say("Wrote %s (mode 600, readable by root only)", EnvFile)

	// 4. the service
	if err := os.MkdirAll(filepath.Dir(s.p(UnitPath)), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(s.p(UnitPath), []byte(unitText), 0o644); err != nil {
		return err
	}
	b, _ := json.Marshal(mf)
	if err := os.WriteFile(s.p(ManifestRel), b, 0o600); err != nil {
		return err
	}
	for _, c := range [][]string{{"daemon-reload"}, {"enable", UnitName}, {"restart", UnitName}} {
		if out, err := s.Run("systemctl", c...); err != nil {
			return fmt.Errorf("systemctl %s failed: %v %s", c[0], err, strings.TrimSpace(out))
		}
	}
	s.say("Started the service %s", UnitName)

	if o.SkipCheck {
		return nil
	}
	return s.check(ctx, o)
}

// check is the plain "connected / waiting for first event" report.
func (s Sys) check(ctx context.Context, o InstallOpts) error {
	url := o.URL
	if url == "" {
		url = DefaultURL
	}
	ev := newEvent("sdk.test", time.Now(), Event{})
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	st, err := SendOne(cctx, SenderConfig{URL: url, Key: o.Key, Version: "install"}, ev)
	s.say("")
	switch {
	case err != nil:
		s.say("Not connected: could not reach %s (%v). The service is installed and keeps trying; check this machine's outbound HTTPS.", url, err)
	case st == 401:
		s.say("Not connected: Dark Eagle rejected the API key (401). Check it in the portal, then run `sudo darkeagle agent install --key <key>` again.")
	case st/100 == 2:
		s.say("Connected: Dark Eagle accepted a test event.")
		s.say("Waiting for the first host event. Real events (ssh logins, sudo use, new ports) appear as they happen;")
		s.say("a health summary follows within a minute. Check any time with: darkeagle agent status")
	default:
		s.say("Not connected: Dark Eagle answered HTTP %d. The service is installed; check `darkeagle agent status` in a minute.", st)
	}
	return nil
}

func Uninstall(s Sys) error {
	if s.UID != 0 {
		return errors.New("uninstalling needs root. Run it again with sudo")
	}
	var mf manifest
	if b, err := os.ReadFile(s.p(ManifestRel)); err == nil {
		json.Unmarshal(b, &mf)
	}
	s.Run("systemctl", "disable", "--now", UnitName)
	rm := func(path, what string) {
		if err := os.Remove(s.p(path)); err == nil {
			s.say("Removed %s", what)
		}
	}
	rm(UnitPath, UnitPath)
	s.Run("systemctl", "daemon-reload")
	if os.RemoveAll(s.p(StateDir)) == nil { // the file-integrity baseline systemd created for the service
		s.say("Removed %s", StateDir)
	}
	rm(EnvFile, EnvFile)
	rm(ManifestRel, ManifestRel)
	os.Remove(s.p("/etc/darkeagle")) // only if empty
	if mf.UserCreated {
		if _, err := s.Run("userdel", UserName); err == nil {
			s.say("Removed the user %s", UserName)
		}
	}
	if mf.BinaryCreated {
		rm(BinaryPath, BinaryPath)
	}
	s.say("Done. Dark Eagle no longer runs on this machine.")
	return nil
}

func (s Sys) nologin() string {
	for _, p := range []string{"/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/nologin"} {
		if _, err := os.Stat(s.p(p)); err == nil {
			return p
		}
	}
	return "/usr/sbin/nologin"
}

func (s Sys) existingGroups(names ...string) []string {
	b, _ := os.ReadFile(s.p("/etc/group"))
	var out []string
	for _, n := range names {
		if strings.Contains("\n"+string(b), "\n"+n+":") {
			out = append(out, n)
		}
	}
	return out
}

// writeEnv writes the env file with mode 600, keeping other lines a previous install had.
func writeEnv(path string, o InstallOpts) error {
	lines := []string{"# Dark Eagle host agent. Keep this file private: mode 600, owned by root.", "# The service reads it through systemd; the agent user never does."}
	keep := map[string]string{}
	if old, err := ParseEnvFile(path); err == nil {
		for k, v := range old {
			keep[k] = v
		}
	}
	keep["DARKEAGLE_API_KEY"] = o.Key
	if o.URL != "" {
		keep["DARKEAGLE_API_URL"] = o.URL
	}
	if o.Service != "" {
		keep["DARKEAGLE_SERVICE"] = o.Service
	}
	for _, k := range []string{"DARKEAGLE_API_KEY", "DARKEAGLE_API_URL", "DARKEAGLE_SERVICE", "DARKEAGLE_ENVIRONMENT", "DARKEAGLE_COLLECTORS", "DARKEAGLE_DOCTOR_INTERVAL"} {
		if v, ok := keep[k]; ok {
			lines = append(lines, k+"="+v)
		} else {
			lines = append(lines, "#"+k+"="+map[string]string{"DARKEAGLE_API_URL": DefaultURL, "DARKEAGLE_SERVICE": "(defaults to the host name)", "DARKEAGLE_ENVIRONMENT": "production",
				"DARKEAGLE_COLLECTORS": "all,-docker", "DARKEAGLE_DOCTOR_INTERVAL": "6h"}[k])
		}
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	return os.Rename(tmp, path)
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// ConfigForClient reads the key and URL for status/test-event: the env file when readable, else the environment.
func ConfigForClient(s Sys, get func(string) string) (Config, error) {
	if m, err := ParseEnvFile(s.p(EnvFile)); err == nil {
		return ConfigFromEnv(func(k string) string { return m[k] })
	}
	return ConfigFromEnv(get)
}

// TestEvent sends one sdk.test event and says what happened.
func TestEvent(ctx context.Context, s Sys, c Config) bool {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	st, err := SendOne(ctx, SenderConfig{URL: c.URL, Key: c.Key, Version: "test-event"}, newEvent("sdk.test", time.Now(), Event{}))
	switch {
	case err != nil:
		s.say("Not sent: could not reach %s (%v)", c.URL, err)
	case st == 401:
		s.say("Not sent: the API key was rejected (401).")
	case st/100 == 2:
		s.say("Test event accepted by Dark Eagle (HTTP %d). It shows on the setup page as the last test event seen.", st)
		return true
	default:
		s.say("Not accepted: HTTP %d %s", st, http.StatusText(st))
	}
	return false
}

// PrintStatus reports the service and what the daemon says about itself. Returns false if it is not healthy.
func PrintStatus(s Sys, statusFile string) bool {
	active := "unknown (systemctl not available)"
	if out, err := s.Run("systemctl", "is-active", UnitName); err == nil || strings.TrimSpace(out) != "" {
		active = strings.TrimSpace(out)
	}
	b, err := os.ReadFile(s.p(statusFile))
	var st Status
	if err != nil || json.Unmarshal(b, &st) != nil {
		if _, e := os.Stat(s.p(UnitPath)); e != nil {
			s.say("Dark Eagle agent: not installed. Install with: sudo darkeagle agent install --key de_...")
		} else {
			s.say("Dark Eagle agent: service is %s, but it has not reported yet (just started, or not running).", active)
		}
		return false
	}
	stale := time.Since(st.UpdatedAt) > time.Minute
	s.say("Dark Eagle agent %s", st.Version)
	s.say("  Service:     %s, pid %d, up %s%s", active, st.PID, time.Since(st.StartedAt).Round(time.Second), map[bool]string{true: " (status is stale)", false: ""}[stale])
	healthy := active == "active" && !stale
	switch {
	case st.Quiet:
		s.say("  Connection:  the API key was rejected. Fix DARKEAGLE_API_KEY in %s and restart the service.", EnvFile)
		healthy = false
	case st.Sent == 0 && st.LastError == "":
		s.say("  Connection:  waiting for the first event (nothing has happened on this host yet that the agent reports)")
	case st.Sent == 0:
		s.say("  Connection:  not connected yet: %s", st.LastError)
		healthy = false
	case st.LastError != "":
		s.say("  Connection:  trouble reaching Dark Eagle (%s). %d events sent so far, %d dropped.", st.LastError, st.Sent, st.Dropped)
	default:
		s.say("  Connection:  connected. %d events sent, last accepted %s ago, %d dropped.", st.Sent, time.Since(st.LastOK).Round(time.Second), st.Dropped)
	}
	var parts []string
	for _, n := range AllCollectors {
		parts = append(parts, n+": "+st.Collectors[n])
	}
	s.say("  Collectors:  %s", strings.Join(parts, "; "))
	if st.LogSource != "" {
		s.say("  Log source:  %s", st.LogSource)
	}
	return healthy
}

// RefreshUnit rewrites the service file when this version's text differs from what is installed (a release
// may need new permissions) and reloads systemd. It does nothing if the service was never installed.
// `darkeagle update` calls it through the new program, then restarts the service.
func RefreshUnit(s Sys) error {
	if s.UID != 0 {
		return errors.New("refreshing the service file needs root")
	}
	old, err := os.ReadFile(s.p(UnitPath))
	if err != nil || string(old) == unitText {
		return nil
	}
	if err := os.WriteFile(s.p(UnitPath), []byte(unitText), 0o644); err != nil {
		return err
	}
	if out, err := s.Run("systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %v %s", err, strings.TrimSpace(out))
	}
	s.say("Updated %s", UnitPath)
	return nil
}
