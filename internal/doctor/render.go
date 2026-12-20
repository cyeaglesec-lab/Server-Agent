package doctor

import (
	"fmt"
	"io"
	"strings"
)

type painter struct{ on bool }

func (p painter) c(code, s string) string {
	if !p.on {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (p painter) sev(s Severity) string {
	code := map[Severity]string{Critical: "1;31", High: "31", Medium: "33", Low: "36"}[s]
	return p.c(code, strings.ToUpper(s.String()))
}

// Render prints the human report: summary first, then what to fix first, then details by severity.
func Render(w io.Writer, r *Report, color bool) {
	p := painter{color}
	who := "as a normal user"
	if r.Host.Root {
		who = "as root"
	}
	fmt.Fprintf(w, "%s %s  |  %s  |  %s\n\n", p.c("1", "Dark Eagle doctor"), r.Tool.Version, firstNonEmpty(r.Host.OS, "Linux"), who)
	fmt.Fprintf(w, "Score: %s / 100\n%s\n", p.c("1", fmt.Sprint(r.Score.Value)), r.Score.Verdict)
	fmt.Fprintf(w, "Found: %d critical, %d high, %d medium, %d low\n", r.Counts["critical"], r.Counts["high"], r.Counts["medium"], r.Counts["low"])

	if n := min(3, len(r.Findings)); n > 0 && r.Findings[0].Severity >= Medium {
		fmt.Fprintf(w, "\n%s\n", p.c("1", "Fix these first"))
		for i := 0; i < n && r.Findings[i].Severity >= Medium; i++ {
			f := r.Findings[i]
			fmt.Fprintf(w, "  %d. [%s] %s\n", i+1, p.sev(f.Severity), f.Title)
		}
	}

	for sev := Critical; sev >= Low; sev-- {
		var group []Finding
		for _, f := range r.Findings {
			if f.Severity == sev {
				group = append(group, f)
			}
		}
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n%s\n", p.sev(sev)+p.c("2", fmt.Sprintf("  (%d)", len(group))))
		for _, f := range group {
			fmt.Fprintf(w, "\n  %s  %s\n", p.c("1", f.Title), p.c("2", "["+f.ID+"]"))
			fmt.Fprintf(w, "    What is wrong:  %s\n", wrap(f.What, 74, "                    "))
			fmt.Fprintf(w, "    Why it matters: %s\n", wrap(f.Why, 74, "                    "))
			if len(f.Evidence) > 0 {
				fmt.Fprintf(w, "    Found:          %s\n", strings.Join(f.Evidence, "; "))
			}
			fmt.Fprintln(w, "    How to fix it:")
			for _, c := range f.Fix {
				if strings.HasPrefix(c, "#") {
					fmt.Fprintf(w, "      %s\n", p.c("2", c))
				} else {
					fmt.Fprintf(w, "      $ %s\n", c)
				}
			}
		}
	}

	var skipped, na, bad []string
	for _, c := range r.Checks {
		for _, s := range c.Skipped {
			skipped = append(skipped, fmt.Sprintf("%s: %s (%s)", c.ID, s.Item, s.Reason))
		}
		if c.Status == "not_applicable" {
			na = append(na, fmt.Sprintf("%s (%s)", c.ID, c.Reason))
		}
		if c.Status == "error" {
			bad = append(bad, c.ID+": "+c.Reason)
		}
	}
	if len(skipped) > 0 {
		fmt.Fprintf(w, "\n%s\n", p.c("1", "Skipped, because they need root"))
		for _, s := range skipped {
			fmt.Fprintf(w, "  - %s\n", s)
		}
		fmt.Fprintln(w, "  Run `sudo darkeagle doctor` for the full picture. It only reads, it never changes anything.")
	}
	if len(na) > 0 {
		fmt.Fprintf(w, "\nNot applicable here: %s\n", strings.Join(na, "; "))
	}
	for _, b := range bad {
		fmt.Fprintf(w, "\nA check failed and was left out: %s\n", b)
	}
	if len(r.Findings) == 0 && len(skipped) == 0 {
		fmt.Fprintln(w, "\nNothing to fix.")
	}
	fmt.Fprintf(w, "\n%d checks in %d ms. Nothing was changed on this machine and nothing was sent anywhere.\n", len(r.Checks), r.DurationMs)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func wrap(s string, width int, indent string) string {
	var out, line []string
	n := 0
	for _, w := range strings.Fields(s) {
		if n+len(w) > width && len(line) > 0 {
			out = append(out, strings.Join(line, " "))
			line, n = nil, 0
		}
		line = append(line, w)
		n += len(w) + 1
	}
	out = append(out, strings.Join(line, " "))
	return strings.Join(out, "\n"+indent)
}
