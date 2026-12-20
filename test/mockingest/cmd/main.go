// Command mockingest runs the mock ingest server on its own, for container tests.
// It prints one line per new event and the URL it listens on.
package main

import (
	"fmt"
	"os"
	"time"

	"darkeagle/test/mockingest"
)

func main() {
	srv := mockingest.New(os.Args[1])
	fmt.Println("URL", srv.URL)
	seen, seenErr := 0, 0
	for {
		time.Sleep(300 * time.Millisecond)
		ev := srv.Events()
		for ; seen < len(ev); seen++ {
			e := ev[seen]
			fmt.Printf("EVENT %v %v\n", e["type"], summary(e))
		}
		errs := srv.Errors()
		for ; seenErr < len(errs); seenErr++ {
			fmt.Println("SCHEMA-ERROR", errs[seenErr])
		}
	}
}

func summary(e map[string]any) string {
	out := ""
	for _, k := range []string{"outcome", "method", "user", "userExists", "ip", "port", "scope", "process", "change", "file", "name", "kind", "path", "fail2ban", "sshdJail", "initial", "privileged", "score"} {
		if v, ok := e[k]; ok {
			out += fmt.Sprintf("%s=%v ", k, v)
		}
	}
	return out
}
