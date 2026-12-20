package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// F is one fixture entry. Age makes the file look that old; Link makes it a symlink.
type F struct {
	P    string
	C    string
	M    os.FileMode
	Age  time.Duration
	Link string
}

type fakeCmds map[string]string // "name arg arg" -> stdout; missing = command not found

// newEnv builds a fixture tree in a temp dir and an Env that reads it.
func newEnv(t *testing.T, uid int, cmds fakeCmds, files ...F) *Env {
	t.Helper()
	root := t.TempDir()
	now := time.Now()
	for _, f := range files {
		p := filepath.Join(root, f.P)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if f.Link != "" {
			if err := os.Symlink(f.Link, p); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if strings.HasSuffix(f.P, "/") {
			os.MkdirAll(p, 0o755)
			if f.M != 0 {
				os.Chmod(p, f.M)
			}
			continue
		}
		m := f.M
		if m == 0 {
			m = 0o644
		}
		if err := os.WriteFile(p, []byte(f.C), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Chmod(p, m)
		if f.Age != 0 {
			os.Chtimes(p, now.Add(-f.Age), now.Add(-f.Age))
		}
	}
	e := &Env{Root: root, UID: uid, Now: now}
	e.Run = func(name string, args ...string) (string, error) {
		if out, ok := cmds[strings.TrimSpace(name+" "+strings.Join(args, " "))]; ok {
			if strings.HasPrefix(out, "ERR:") {
				return "", os.ErrPermission
			}
			return out, nil
		}
		return "", os.ErrNotExist
	}
	e.DockerGet = func(string) ([]byte, error) { return nil, os.ErrNotExist }
	return e
}

func ids(r Result) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.ID)
	}
	return out
}

func has(r Result, id string) bool {
	for _, f := range r.Findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

func sevOf(r Result, id string) Severity {
	for _, f := range r.Findings {
		if f.ID == id {
			return f.Severity
		}
	}
	return 0
}

// expect fails unless exactly the wanted ids are present.
func expect(t *testing.T, r Result, want ...string) {
	t.Helper()
	got := map[string]bool{}
	for _, id := range ids(r) {
		got[id] = true
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("missing finding %s (got %v)", w, ids(r))
		}
		delete(got, w)
	}
	for g := range got {
		t.Errorf("unexpected finding %s", g)
	}
}
