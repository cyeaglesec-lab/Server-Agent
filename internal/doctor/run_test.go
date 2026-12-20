package doctor

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestScore(t *testing.T) {
	cases := []struct {
		c    map[string]int
		want int
	}{
		{map[string]int{}, 100},
		{map[string]int{"low": 9}, 95},
		{map[string]int{"medium": 2}, 94},
		{map[string]int{"medium": 50}, 85},
		{map[string]int{"high": 1}, 90},
		{map[string]int{"high": 9}, 70},
		{map[string]int{"critical": 1}, 70},
		{map[string]int{"critical": 5, "high": 5, "medium": 9, "low": 9}, 0},
	}
	for _, c := range cases {
		if got := ScoreOf(c.c); got != c.want {
			t.Errorf("%v: %d want %d", c.c, got, c.want)
		}
	}
}

func TestRunOnlyAndUnknown(t *testing.T) {
	e := newEnv(t, 1000, nil, F{P: "/etc/ssh/sshd_config", C: "PermitRootLogin yes\nPasswordAuthentication no\n"})
	rep, err := Run(e, []string{"ssh"}, "test")
	if err != nil || len(rep.Checks) != 1 || rep.Counts["high"] != 1 || rep.ExitCode() != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
	if _, err := Run(e, []string{"nope"}, "test"); err == nil {
		t.Fatal("unknown id must be an error")
	}
}

func TestRunAllNonRootNeverFailsAndRendersSkips(t *testing.T) {
	e := newEnv(t, 1000, nil, F{P: "/etc/passwd", C: passwdBase}, F{P: "/etc/os-release", C: "PRETTY_NAME=\"Test OS\"\nID=debian\n"})
	rep, err := Run(e, nil, "0.0.0")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	Render(&out, rep, false)
	if !strings.Contains(out.String(), "need root") || strings.Contains(out.String(), "\x1b[") {
		t.Errorf("unexpected output:\n%s", out.String())
	}
	b, _ := json.Marshal(rep)
	if !strings.Contains(string(b), `"schemaVersion":1`) {
		t.Error("schemaVersion missing")
	}
}

func TestEveryFindingIsComplete(t *testing.T) {
	// Plant one of everything cheap and make sure each finding has all required text.
	e := newEnv(t, 0, fakeCmds{"sshd -T": "permitrootlogin yes\npasswordauthentication yes\npermitemptypasswords yes\nx11forwarding yes\nmaxauthtries 9\nciphers 3des-cbc\n"},
		F{P: "/etc/ssh/sshd_config"}, F{P: "/etc/passwd", C: passwdBase + "toor:x:0:0::/:/bin/sh\n"}, F{P: "/etc/os-release", C: "ID=debian\n"})
	rep, _ := Run(e, nil, "t")
	if len(rep.Findings) < 8 {
		t.Fatalf("expected many findings, got %d", len(rep.Findings))
	}
	for _, f := range rep.Findings {
		if f.ID == "" || f.Title == "" || f.What == "" || f.Why == "" || len(f.Fix) == 0 || f.Severity == 0 || !strings.HasPrefix(f.ID, f.Check+".") {
			t.Errorf("incomplete finding: %+v", f)
		}
	}
}
