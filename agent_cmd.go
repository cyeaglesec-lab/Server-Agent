package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"darkeagle/internal/agent"
)

func realSys() agent.Sys {
	exe, _ := os.Executable()
	return agent.Sys{UID: os.Geteuid(), Exe: exe, Out: os.Stdout, Run: func(name string, args ...string) (string, error) {
		out, err := exec.Command(name, args...).CombinedOutput()
		return string(out), err
	}}
}

func runAgent(args []string) int {
	if len(args) == 0 {
		agentUsage(os.Stderr)
		return 2
	}
	rest := args[1:]
	switch args[0] {
	case "run":
		// Reads only environment variables: systemd loads the root-only env file for us.
		cfg, err := agent.ConfigFromEnv(os.Getenv)
		if err != nil {
			fmt.Fprintln(os.Stderr, "darkeagle agent:", err)
			return 2
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		logf := func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }
		if err := agent.Run(ctx, cfg, version, logf); err != nil {
			fmt.Fprintln(os.Stderr, "darkeagle agent:", err)
			return 1
		}
		return 0
	case "install":
		fs := flag.NewFlagSet("install", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		key := fs.String("key", "", "API key (de_...); use - to read it from stdin, or set DARKEAGLE_API_KEY")
		url := fs.String("url", "", "API URL (default https://api.dark.cyeagle.io)")
		service := fs.String("service", "", "service name (default: host name)")
		if err := fs.Parse(rest); err != nil {
			fmt.Fprintln(os.Stderr, "darkeagle agent install:", err)
			return 2
		}
		k := *key
		if k == "-" {
			b, _ := io.ReadAll(io.LimitReader(os.Stdin, 256))
			k = strings.TrimSpace(string(b))
		}
		if k == "" {
			k = os.Getenv("DARKEAGLE_API_KEY")
		}
		if err := agent.Install(context.Background(), realSys(), agent.InstallOpts{Key: k, URL: *url, Service: *service}); err != nil {
			fmt.Fprintln(os.Stderr, "darkeagle agent install:", err)
			return 1
		}
		return 0
	case "refresh-unit": // run by `darkeagle update` through the new program
		if err := agent.RefreshUnit(realSys()); err != nil {
			fmt.Fprintln(os.Stderr, "darkeagle agent refresh-unit:", err)
			return 1
		}
		return 0
	case "uninstall":
		if err := agent.Uninstall(realSys()); err != nil {
			fmt.Fprintln(os.Stderr, "darkeagle agent uninstall:", err)
			return 1
		}
		return 0
	case "status":
		if agent.PrintStatus(realSys(), agent.StatusPath) {
			return 0
		}
		return 1
	case "test-event":
		s := realSys()
		cfg, err := agent.ConfigForClient(s, os.Getenv)
		if err != nil {
			fmt.Fprintln(os.Stderr, "darkeagle agent test-event:", err, "(as a normal user, set DARKEAGLE_API_KEY, or run with sudo)")
			return 2
		}
		if agent.TestEvent(context.Background(), s, cfg) {
			return 0
		}
		return 1
	}
	fmt.Fprintf(os.Stderr, "darkeagle agent: unknown command %q\n\n", args[0])
	agentUsage(os.Stderr)
	return 2
}

func agentUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  sudo darkeagle agent install --key de_... [--service NAME] [--url URL]
  sudo darkeagle agent uninstall
  darkeagle agent status
  darkeagle agent test-event
  darkeagle agent run              (what the service runs; reads DARKEAGLE_* variables)
`)
}
