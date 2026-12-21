package agent

import (
	"bufio"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	DefaultURL = "https://api.dark.cyeagle.io"
	EnvFile    = "/etc/darkeagle/agent.env"
)

var AllCollectors = []string{"ssh", "sudo", "accounts", "ports", "persistence", "files", "docker", "doctor", "metrics"}

var keyShape = regexp.MustCompile(`^de_[A-Za-z0-9_-]{43}$`)

type Config struct {
	Key, URL, Service, Environment string
	Collectors                     map[string]bool
	DoctorEvery                    time.Duration
	AuthLog                        string // read this log file instead of journald / auth.log (tests, odd setups)
	DockerSock                     string
	Root                           string                                            // filesystem prefix, for tests
	Poll                           time.Duration                                     // base polling step, for tests
	StatusFile                     string                                            // where the daemon writes its small status JSON
	StateDir                       string                                            // where the file-integrity baseline is kept ("" = memory only)
	SendEvery                      time.Duration                                     // batch interval, default 5s (tests shorten it)
	RunCmd                         func(name string, args ...string) (string, error) // tests: replaces the doctor's command runner
}

// ConfigFromEnv builds the config from DARKEAGLE_* variables. The daemon only ever reads the
// environment (systemd loads /etc/darkeagle/agent.env as root and hands the values over).
func ConfigFromEnv(get func(string) string) (Config, error) {
	c := Config{Key: strings.TrimSpace(get("DARKEAGLE_API_KEY")), URL: strings.TrimSpace(get("DARKEAGLE_API_URL")),
		Service: get("DARKEAGLE_SERVICE"), Environment: get("DARKEAGLE_ENVIRONMENT"), AuthLog: get("DARKEAGLE_AUTH_LOG"),
		DockerSock: get("DARKEAGLE_DOCKER_SOCKET"), StatusFile: get("DARKEAGLE_STATUS_FILE"), DoctorEvery: 6 * time.Hour}
	c.StateDir = get("DARKEAGLE_STATE_DIR")
	if c.StateDir == "" { // systemd sets STATE_DIRECTORY for StateDirectory=
		c.StateDir, _, _ = strings.Cut(get("STATE_DIRECTORY"), ":")
	}
	if c.Key == "" {
		return c, fmt.Errorf("DARKEAGLE_API_KEY is not set (see /etc/darkeagle/agent.env)")
	}
	if !strings.HasPrefix(c.Key, "de_") {
		return c, fmt.Errorf("DARKEAGLE_API_KEY does not look like a Dark Eagle key (it starts with de_)")
	}
	if c.URL == "" {
		c.URL = DefaultURL
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" {
		return c, fmt.Errorf("DARKEAGLE_API_URL is not a valid URL")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return c, fmt.Errorf("DARKEAGLE_API_URL must be https (plain http is only accepted for localhost)")
	}
	if c.DockerSock == "" {
		c.DockerSock = "/var/run/docker.sock"
	}
	if v := get("DARKEAGLE_DOCTOR_INTERVAL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || (d != 0 && d < time.Minute) {
			return c, fmt.Errorf("DARKEAGLE_DOCTOR_INTERVAL must be a duration of at least 1m, like 6h (or 0 to turn it off)")
		}
		c.DoctorEvery = d
	}
	c.Collectors = map[string]bool{}
	for _, n := range AllCollectors {
		c.Collectors[n] = true
	}
	for _, w := range strings.FieldsFunc(get("DARKEAGLE_COLLECTORS"), func(r rune) bool { return r == ',' || r == ' ' }) {
		off := strings.HasPrefix(w, "-")
		name := strings.TrimPrefix(w, "-")
		if name == "all" {
			continue
		}
		if _, ok := c.Collectors[name]; !ok {
			return c, fmt.Errorf("unknown collector %q in DARKEAGLE_COLLECTORS (known: %s)", name, strings.Join(AllCollectors, ", "))
		}
		c.Collectors[name] = !off
	}
	return c, nil
}

func isLoopback(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

// KeyLooksRight is true for the documented shape: de_ plus 43 characters.
func KeyLooksRight(k string) bool { return keyShape.MatchString(k) }

// ParseEnvFile reads KEY=value lines (no shell expansion, same rules as systemd's EnvironmentFile for plain values).
func ParseEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if k, v, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(l, "#") {
			m[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return m, sc.Err()
}

func (c Config) step(d time.Duration) time.Duration {
	if c.Poll > 0 {
		return c.Poll
	}
	return d
}
