package doctor

import (
	"os"
	"testing"
)

const dockerList = `[{"Id":"aaa"},{"Id":"bbb"},{"Id":"ccc"}]`

var dockerJSON = map[string]string{
	"/containers/aaa/json": `{"Name":"/web","Config":{"Image":"nginx:1.27"},"HostConfig":{"Privileged":false,"NetworkMode":"bridge","Binds":null},"NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"80"}]}}}`,
	"/containers/bbb/json": `{"Name":"/db","Config":{"Image":"postgres"},"HostConfig":{"Privileged":true,"NetworkMode":"host","Binds":["/var/run/docker.sock:/var/run/docker.sock"]},"NetworkSettings":{"Ports":{"5432/tcp":[{"HostIp":"0.0.0.0","HostPort":"5432"}]}}}`,
	"/containers/ccc/json": `{"Name":"/cache","Config":{"Image":"redis@sha256:abc"},"HostConfig":{"NetworkMode":"bridge"},"NetworkSettings":{"Ports":{"6379/tcp":[{"HostIp":"127.0.0.1","HostPort":"6379"}]}}}`,
}

func TestDocker(t *testing.T) {
	e := newEnv(t, 0, nil, F{P: "/var/run/docker.sock", M: 0o666}, F{P: "/etc/group", C: "docker:x:999:alice,bob\nroot:x:0:\n"})
	e.DockerGet = func(p string) ([]byte, error) {
		if p == "/containers/json" {
			return []byte(dockerList), nil
		}
		if b, ok := dockerJSON[p]; ok {
			return []byte(b), nil
		}
		return nil, os.ErrNotExist
	}
	r := checkDocker(e)
	expect(t, r, "docker.socket-open", "docker.group-members", "docker.privileged", "docker.host-namespace",
		"docker.socket-mounted", "docker.public-db-port", "docker.unpinned-image")
	for _, f := range r.Findings {
		if f.ID == "docker.unpinned-image" && (f.Count != 1 || f.Evidence[0] != "db") {
			t.Errorf("unpinned should be only db: %+v", f)
		}
	}
}

func TestDockerNotInstalledAndNoAccess(t *testing.T) {
	if r := checkDocker(newEnv(t, 0, nil)); r.NotApplicable == "" {
		t.Error("want not applicable")
	}
	e := newEnv(t, 1000, nil, F{P: "/var/run/docker.sock", M: 0o660})
	e.DockerGet = func(string) ([]byte, error) { return nil, os.ErrPermission }
	r := checkDocker(e)
	if len(r.Skipped) != 1 || len(r.Findings) != 0 {
		t.Errorf("want a single skip: %+v", r)
	}
}
