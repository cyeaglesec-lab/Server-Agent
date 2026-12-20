package doctor

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"
)

const SchemaVersion = 1

// All checks, in the order they are shown. The id is what --only takes.
var Checks = []Check{
	{"ssh", "SSH server settings", checkSSH},
	{"network", "Services reachable from the network", checkNetwork},
	{"firewall", "Firewall", checkFirewall},
	{"updates", "Updates and reboots", checkUpdates},
	{"accounts", "Accounts and sudo", checkAccounts},
	{"files", "Risky files and permissions", checkFiles},
	{"persistence", "Scheduled jobs and odd processes", checkPersistence},
	{"docker", "Docker", checkDocker},
	{"logging", "Logging and time", checkLogging},
	{"kernel", "Kernel settings", checkKernel},
}

type CheckStatus struct {
	ID            string `json:"id"`
	Title         string `json:"title"`
	Status        string `json:"status"` // ok | findings | partial | not_applicable | error
	Reason        string `json:"reason,omitempty"`
	Skipped       []Skip `json:"skipped,omitempty"`
	DurationMs    int64  `json:"durationMs"`
	FindingsCount int    `json:"findings"`
}

type Report struct {
	SchemaVersion int            `json:"schemaVersion"`
	Tool          ToolInfo       `json:"tool"`
	Host          HostInfo       `json:"host"`
	StartedAt     string         `json:"startedAt"`
	DurationMs    int64          `json:"durationMs"`
	Score         Score          `json:"score"`
	Counts        map[string]int `json:"counts"`
	Findings      []Finding      `json:"findings"`
	Checks        []CheckStatus  `json:"checks"`
}

type ToolInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type HostInfo struct {
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Kernel   string `json:"kernel"`
	Arch     string `json:"arch"`
	Root     bool   `json:"ranAsRoot"`
}

type Score struct {
	Value   int    `json:"value"`
	Verdict string `json:"verdict"`
}

// ScoreOf is 100 minus capped penalties: critical 30 each (cap 60), high 10 each (cap 30),
// medium 3 each (cap 15), low 1 each (cap 5). Never below 0.
func ScoreOf(counts map[string]int) int {
	pen := min(60, 30*counts["critical"]) + min(30, 10*counts["high"]) + min(15, 3*counts["medium"]) + min(5, counts["low"])
	return max(0, 100-pen)
}

func Verdict(score int, counts map[string]int) string {
	switch {
	case counts["critical"] > 0:
		return fmt.Sprintf("Act today: %s that someone could use right now.", plural(counts["critical"], "critical problem"))
	case counts["high"] > 0:
		return fmt.Sprintf("Needs attention soon: %s worth fixing this week.", plural(counts["high"], "serious problem"))
	case counts["medium"] > 0:
		return fmt.Sprintf("Mostly fine: %s to tidy up.", plural(counts["medium"], "medium problem"))
	case counts["low"] > 0:
		return "Looking good: only small things left."
	}
	return "Looking good: nothing found."
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// Run executes the selected checks (nil = all). It never fails because of root: it records skips.
func Run(e *Env, only []string, version string) (*Report, error) {
	sel := map[string]bool{}
	for _, id := range only {
		ok := false
		for _, c := range Checks {
			ok = ok || c.ID == id
		}
		if !ok {
			return nil, fmt.Errorf("unknown check %q (known: %s)", id, strings.Join(CheckIDs(), ", "))
		}
		sel[id] = true
	}
	start := time.Now()
	rep := &Report{SchemaVersion: SchemaVersion, Tool: ToolInfo{"darkeagle", version}, StartedAt: start.UTC().Format(time.RFC3339),
		Findings: []Finding{}, Checks: []CheckStatus{}}
	host, _ := os.Hostname()
	pretty, _, _ := e.OSRelease()
	rep.Host = HostInfo{Hostname: host, OS: pretty, Kernel: strings.TrimSpace(strings.Join(strings.Fields(e.Text("/proc/sys/kernel/osrelease")), " ")), Arch: runtime.GOARCH, Root: e.IsRoot()}
	for _, c := range Checks {
		if len(sel) > 0 && !sel[c.ID] {
			continue
		}
		t0 := time.Now()
		res := safeRun(c, e)
		st := CheckStatus{ID: c.ID, Title: c.Title, Skipped: res.Skipped, DurationMs: time.Since(t0).Milliseconds(), FindingsCount: len(res.Findings)}
		switch {
		case strings.HasPrefix(res.NotApplicable, "error"):
			st.Status, st.Reason = "error", res.NotApplicable
		case res.NotApplicable != "":
			st.Status, st.Reason = "not_applicable", res.NotApplicable
		case len(res.Skipped) > 0:
			st.Status = "partial"
		case len(res.Findings) > 0:
			st.Status = "findings"
		default:
			st.Status = "ok"
		}
		rep.Checks = append(rep.Checks, st)
		rep.Findings = append(rep.Findings, res.Findings...)
	}
	sort.SliceStable(rep.Findings, func(i, j int) bool { return rep.Findings[i].Severity > rep.Findings[j].Severity })
	rep.Counts = map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}
	for _, f := range rep.Findings {
		rep.Counts[f.Severity.String()]++
	}
	rep.Score.Value = ScoreOf(rep.Counts)
	rep.Score.Verdict = Verdict(rep.Score.Value, rep.Counts)
	rep.DurationMs = time.Since(start).Milliseconds()
	return rep, nil
}

// safeRun keeps one broken check from taking the report down.
func safeRun(c Check, e *Env) (res Result) {
	defer func() {
		if r := recover(); r != nil {
			res = Result{NotApplicable: fmt.Sprintf("error: the %s check failed (%v)", c.ID, r)}
		}
	}()
	return c.Run(e)
}

func CheckIDs() []string {
	var o []string
	for _, c := range Checks {
		o = append(o, c.ID)
	}
	return o
}

// ExitCode: 0 nothing above low, 1 medium or worse.
func (r *Report) ExitCode() int {
	if r.Counts["critical"]+r.Counts["high"]+r.Counts["medium"] > 0 {
		return 1
	}
	return 0
}
