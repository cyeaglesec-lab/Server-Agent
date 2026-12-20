// Package doctor is the read-only host check behind `darkeagle doctor`.
package doctor

import (
	"encoding/json"
	"fmt"
	"sort"
)

type Severity int

const (
	Low Severity = iota + 1
	Medium
	High
	Critical
)

var sevNames = map[Severity]string{Low: "low", Medium: "medium", High: "high", Critical: "critical"}

func (s Severity) String() string { return sevNames[s] }

func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

func (s *Severity) UnmarshalJSON(b []byte) error {
	var n string
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	for k, v := range sevNames {
		if v == n {
			*s = k
			return nil
		}
	}
	return fmt.Errorf("unknown severity %q", n)
}

// Finding is one problem. Evidence holds names and counts only, never contents.
type Finding struct {
	ID       string   `json:"id"`
	Check    string   `json:"check"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	What     string   `json:"what"`
	Why      string   `json:"why"`
	Fix      []string `json:"fix"`
	Evidence []string `json:"evidence,omitempty"`
	Count    int      `json:"count,omitempty"`
}

// Skip is something a check could not look at, and why.
type Skip struct {
	Item   string `json:"item"`
	Reason string `json:"reason"` // "needs root" or another short reason
}

// Result is what one check returns. NotApplicable (a reason) means the check had nothing to look at.
type Result struct {
	Findings      []Finding
	Skipped       []Skip
	NotApplicable string
}

type Check struct {
	ID    string
	Title string
	Run   func(*Env) Result
}

func (r *Result) add(f Finding) { r.Findings = append(r.Findings, f) }

func (r *Result) skipRoot(item string) { r.Skipped = append(r.Skipped, Skip{item, "needs root"}) }

// evidenceList sorts and caps a list of names for display.
func evidenceList(items []string, max int) []string {
	sort.Strings(items)
	if len(items) > max {
		more := len(items) - max
		items = append(items[:max:max], fmt.Sprintf("and %d more", more))
	}
	return items
}
