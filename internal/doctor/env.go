package doctor

import (
	"bytes"
	"context"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Env is everything a check may touch. Checks never call os or exec directly,
// so tests can point them at a fixture tree and canned command output.
type Env struct {
	Root string // filesystem prefix; "" on a real host
	UID  int
	Now  time.Time
	// Run runs a command (LC_ALL=C, 20 s timeout) and returns stdout only.
	Run func(name string, args ...string) (string, error)
	// DockerGet does a GET on the Docker unix socket, e.g. "/containers/json".
	DockerGet func(path string) ([]byte, error)
}

func NewEnv() *Env {
	e := &Env{UID: os.Getuid(), Now: time.Now()}
	e.Run = runCmd
	e.DockerGet = func(p string) ([]byte, error) { return dockerGet(e.path("/var/run/docker.sock"), p) }
	return e
}

func (e *Env) IsRoot() bool { return e.UID == 0 }

func (e *Env) path(p string) string { return filepath.Join(e.Root, p) }

func (e *Env) ReadFile(p string) ([]byte, error)       { return os.ReadFile(e.path(p)) }
func (e *Env) ReadDir(p string) ([]os.DirEntry, error) { return os.ReadDir(e.path(p)) }
func (e *Env) Lstat(p string) (os.FileInfo, error)     { return os.Lstat(e.path(p)) }
func (e *Env) Stat(p string) (os.FileInfo, error)      { return os.Stat(e.path(p)) }
func (e *Env) Readlink(p string) (string, error)       { return os.Readlink(e.path(p)) }
func (e *Env) Exists(p string) bool                    { _, err := os.Lstat(e.path(p)); return err == nil }

// Text returns a file as a string, or "" if it cannot be read.
func (e *Env) Text(p string) string {
	b, err := e.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(b)
}

// Lines returns trimmed, non-empty, non-comment lines of a file.
func (e *Env) Lines(p string) []string {
	var out []string
	for _, l := range strings.Split(e.Text(p), "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// Walk visits a tree with logical (root-stripped) paths. Unreadable directories are
// counted, not fatal. It stops after limit entries and reports whether it was cut short.
func (e *Env) Walk(root string, limit int, fn func(p string, d fs.DirEntry) error) (denied int, capped bool) {
	n := 0
	_ = filepath.WalkDir(e.path(root), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsPermission(err) {
				denied++
			}
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if n++; n > limit {
			capped = true
			return fs.SkipAll
		}
		logical := strings.TrimPrefix(p, e.Root)
		if logical == "" {
			logical = "/"
		}
		return fn(logical, d)
	})
	return denied, capped
}

func runCmd(name string, args ...string) (string, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		for _, d := range []string{"/usr/sbin", "/sbin", "/usr/local/sbin"} {
			if _, e2 := os.Stat(filepath.Join(d, name)); e2 == nil {
				path, err = filepath.Join(d, name), nil
				break
			}
		}
		if err != nil {
			return "", exec.ErrNotFound
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	var out bytes.Buffer
	cmd.Stdout = &out // stderr is dropped on purpose (apt prints warnings there)
	err = cmd.Run()
	return out.String(), err
}

func dockerGet(sock, p string) ([]byte, error) {
	c := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}},
	}
	resp, err := c.Get("http://docker" + p)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var b bytes.Buffer
	if _, err := b.ReadFrom(resp.Body); err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, os.ErrInvalid
	}
	return b.Bytes(), nil
}

// OSRelease returns PRETTY_NAME, ID and the ID_LIKE words of /etc/os-release.
func (e *Env) OSRelease() (pretty, id string, like []string) {
	for _, l := range e.Lines("/etc/os-release") {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "PRETTY_NAME":
			pretty = v
		case "ID":
			id = v
		case "ID_LIKE":
			like = strings.Fields(v)
		}
	}
	return
}

// Family is "debian", "rhel" or "".
func (e *Env) Family() string {
	_, id, like := e.OSRelease()
	for _, w := range append([]string{id}, like...) {
		switch w {
		case "debian", "ubuntu":
			return "debian"
		case "rhel", "fedora", "centos", "rocky", "almalinux":
			return "rhel"
		}
	}
	return ""
}

// ProcRunning reports whether any readable process has this comm name.
func (e *Env) ProcRunning(comm string) bool {
	ents, _ := e.ReadDir("/proc")
	for _, d := range ents {
		if !isPID(d.Name()) {
			continue
		}
		if strings.TrimSpace(e.Text("/proc/"+d.Name()+"/comm")) == comm {
			return true
		}
	}
	return false
}

func isPID(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// ServiceActive is true when systemd says the unit is active or a process with that comm runs.
func (e *Env) ServiceActive(unit string, comms ...string) bool {
	if e.Exists("/run/systemd/system") {
		if out, err := e.Run("systemctl", "is-active", unit); err == nil && strings.TrimSpace(out) == "active" {
			return true
		}
	}
	for _, c := range comms {
		if e.ProcRunning(c) {
			return true
		}
	}
	return false
}

// UnixGet does a GET over a unix socket (the Docker API), 10 s timeout.
func UnixGet(sock, path string) ([]byte, error) { return dockerGet(sock, path) }
