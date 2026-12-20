package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"darkeagle/internal/update"
)

func runUpdate(args []string) int {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	check := fs.Bool("check", false, "only say whether a newer version exists")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: sudo darkeagle update [--check]")
		return 2
	}
	exe, _ := os.Executable()
	exe, _ = filepath.EvalSymlinks(exe)
	s := realSys()
	err := update.Run(context.Background(), update.Options{Version: version, Check: *check, Arch: runtime.GOARCH,
		UID: os.Geteuid(), Exe: exe, Run: s.Run, Out: os.Stdout})
	if err != nil {
		fmt.Fprintln(os.Stderr, "darkeagle update:", err)
		return 1
	}
	return 0
}
