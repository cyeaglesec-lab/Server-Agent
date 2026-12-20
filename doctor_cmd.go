package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"darkeagle/internal/doctor"
)

func runDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", false, "print the report as JSON")
	only := fs.String("only", "", "comma-separated check ids: "+strings.Join(doctor.CheckIDs(), ", "))
	noColor := fs.Bool("no-color", false, "no colours")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "darkeagle doctor: bad arguments (try: darkeagle doctor --only ssh,network --no-color)\n")
		return 2
	}
	var ids []string
	for _, s := range strings.Split(*only, ",") {
		if s = strings.TrimSpace(s); s != "" {
			ids = append(ids, s)
		}
	}
	rep, err := doctor.Run(doctor.NewEnv(), ids, version)
	if err != nil {
		fmt.Fprintln(os.Stderr, "darkeagle doctor:", err)
		return 2
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintln(os.Stderr, "darkeagle doctor:", err)
			return 2
		}
	} else {
		doctor.Render(os.Stdout, rep, !*noColor && os.Getenv("NO_COLOR") == "" && isTerminal(os.Stdout))
	}
	return rep.ExitCode()
}

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
