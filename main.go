// darkeagle is the Dark Eagle tool for Linux servers: `doctor` (stage 1) and `agent` (stage 2).
package main

import (
	"fmt"
	"os"
	"runtime"
)

var version = "0.1.0"

func main() {
	if runtime.GOOS != "linux" {
		fmt.Fprintln(os.Stderr, "darkeagle is for Linux servers only (it works inside WSL, not on Windows or macOS itself).")
		os.Exit(2)
	}
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "doctor":
		os.Exit(runDoctor(os.Args[2:]))
	case "agent":
		os.Exit(runAgent(os.Args[2:]))
	case "update":
		os.Exit(runUpdate(os.Args[2:]))
	case "version", "--version", "-v":
		fmt.Println("darkeagle", version)
	case "help", "--help", "-h":
		usage(os.Stdout)
	default:
		fmt.Fprintf(os.Stderr, "darkeagle: unknown command %q\n\n", os.Args[1])
		usage(os.Stderr)
		os.Exit(2)
	}
}

func usage(w *os.File) {
	fmt.Fprint(w, `Dark Eagle for Linux servers

Usage:
  darkeagle doctor [--json] [--only ssh,network,...] [--no-color]
      Check this machine and print a score with plain-language fixes.
      Read-only, needs no account, works without root (and says what it skipped).
      Exit code: 0 nothing above low, 1 medium or worse found, 2 the tool itself failed.
  sudo darkeagle agent install --key de_...
      Run the small background service that sends host events (ssh logins, sudo,
      new ports, ...) to Dark Eagle. Also: agent uninstall | status | test-event.
  sudo darkeagle update [--check]
      Update this program to the latest release (checks SHA-256 and the release signature,
      then restarts the service). --check only says whether a newer version exists.
      It never runs by itself: updating is always your decision.
  darkeagle version
`)
}
