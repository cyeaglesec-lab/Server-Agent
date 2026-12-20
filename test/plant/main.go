// plant is a test helper for the container runs. It is never part of the darkeagle binary.
//
//	plant listen 6379 5432      listen on 0.0.0.0 on those ports and hold the sockets open
//	plant docker-socket PATH    serve a fake Docker API (one risky container) on a world-writable unix socket
package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

const containers = `[{"Id":"aaa"},{"Id":"bbb"}]`

var inspect = map[string]string{
	"/containers/aaa/json": `{"Name":"/web","Config":{"Image":"nginx:1.27"},"HostConfig":{"NetworkMode":"bridge"},"NetworkSettings":{"Ports":{}}}`,
	"/containers/bbb/json": `{"Name":"/planted-db","Config":{"Image":"postgres:latest"},"HostConfig":{"Privileged":true,"NetworkMode":"host","Binds":["/var/run/docker.sock:/var/run/docker.sock"]},"NetworkSettings":{"Ports":{"5432/tcp":[{"HostIp":"0.0.0.0","HostPort":"5432"}]}}}`,
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: plant listen PORT... | plant docker-socket PATH")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "listen":
		for _, p := range os.Args[2:] {
			l, err := net.Listen("tcp", "0.0.0.0:"+p)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					c.Close()
				}
			}()
		}
		select {}
	case "docker-socket":
		os.Remove(os.Args[2])
		l, err := net.Listen("unix", os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Chmod(os.Args[2], 0o666)
		mux := http.NewServeMux()
		mux.HandleFunc("/containers/json", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, containers) })
		mux.HandleFunc("/containers/", func(w http.ResponseWriter, r *http.Request) {
			if b, ok := inspect[strings.TrimSuffix(r.URL.Path, "")]; ok {
				fmt.Fprint(w, b)
				return
			}
			http.NotFound(w, r)
		})
		srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		srv.Serve(l)
	}
}
