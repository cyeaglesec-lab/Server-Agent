package agent

import "runtime"

func runtimeLabel() string { return runtime.GOOS + "/" + runtime.GOARCH + " " + runtime.Version() }
