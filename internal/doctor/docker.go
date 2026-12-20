package doctor

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type dockerInspect struct {
	Name       string `json:"Name"`
	Config     struct{ Image string }
	HostConfig struct {
		Privileged  bool
		NetworkMode string
		PidMode     string
		Binds       []string
	}
	NetworkSettings struct {
		Ports map[string][]struct{ HostIp, HostPort string }
	}
}

var dockerDBPorts = map[string]string{"5432": "PostgreSQL", "3306": "MySQL", "6379": "Redis", "27017": "MongoDB", "9200": "Elasticsearch", "11211": "memcached", "2379": "etcd"}

func checkDocker(e *Env) Result {
	sockInfo, err := e.Stat("/var/run/docker.sock")
	if err != nil && !e.Exists("/var/lib/docker") && !e.Exists("/etc/docker") {
		return Result{NotApplicable: "Docker is not installed"}
	}
	var r Result
	if sockInfo != nil && sockInfo.Mode().Perm()&0o002 != 0 {
		r.add(Finding{ID: "docker.socket-open", Check: "docker", Severity: Critical,
			Title: "Every user on the machine can control Docker",
			What:  "The Docker control socket can be used by everyone (its permissions allow all users).",
			Why:   "Control of Docker means root on the host: a container can mount the whole disk. Any user or hacked app on this machine can use it.",
			Fix:   []string{"sudo chmod 660 /var/run/docker.sock", "# permanent: remove any custom socket permission from your docker.service drop-ins / daemon.json"}})
	}
	if members := groupMembers(e, "docker"); len(members) > 0 {
		r.add(Finding{ID: "docker.group-members", Check: "docker", Severity: Medium,
			Title:    "Some users can control Docker, which means they are root",
			What:     "These users are in the docker group: " + strings.Join(members, ", ") + ".",
			Why:      "Being in the docker group is the same as having root on the host, without sudo's password prompt or log.",
			Fix:      []string{"sudo gpasswd -d <user> docker   # for each user who does not really need it"},
			Evidence: members, Count: len(members)})
	}

	body, err := e.DockerGet("/containers/json")
	if err != nil {
		if os.IsPermission(err) || strings.Contains(err.Error(), "permission denied") {
			r.skipRoot("running containers (needs root or the docker group)")
		}
		return r
	}
	var list []struct{ Id string }
	if json.Unmarshal(body, &list) != nil {
		return r
	}
	var priv, hostNS, mounts, dbs, unpinned []string
	for _, c := range list {
		raw, err := e.DockerGet("/containers/" + c.Id + "/json")
		if err != nil {
			continue
		}
		var in dockerInspect
		if json.Unmarshal(raw, &in) != nil {
			continue
		}
		name := strings.TrimPrefix(in.Name, "/")
		if in.HostConfig.Privileged {
			priv = append(priv, name)
		}
		if in.HostConfig.NetworkMode == "host" || in.HostConfig.PidMode == "host" {
			hostNS = append(hostNS, name)
		}
		for _, b := range in.HostConfig.Binds {
			if strings.Contains(b, "docker.sock") {
				mounts = append(mounts, name)
				break
			}
		}
		for port, binds := range in.NetworkSettings.Ports {
			svc, ok := dockerDBPorts[strings.Split(port, "/")[0]]
			for _, b := range binds {
				if ok && (b.HostIp == "0.0.0.0" || b.HostIp == "::" || b.HostIp == "") {
					dbs = append(dbs, fmt.Sprintf("%s: %s on port %s", name, svc, b.HostPort))
				}
			}
		}
		if unpinnedImage(in.Config.Image) {
			unpinned = append(unpinned, name)
		}
	}
	add := func(id string, sev Severity, title, what, why string, fix []string, items []string) {
		if len(items) > 0 {
			r.add(Finding{ID: id, Check: "docker", Severity: sev, Title: title, What: what, Why: why, Fix: fix, Evidence: evidenceList(items, 10), Count: len(items)})
		}
	}
	add("docker.privileged", High, "A container runs with full host powers",
		"Some containers run with --privileged (listed below).",
		"A privileged container can reach every device and escape to the host in one command. If the app inside is hacked, so is the server.",
		[]string{"# remove `privileged: true` / --privileged, add only the one capability it needs, e.g. --cap-add=NET_ADMIN", "docker compose up -d   # recreate the container"}, priv)
	add("docker.host-namespace", High, "A container shares the host's network or process list",
		"Some containers use the host network or the host process list (listed below).",
		"It skips the isolation containers give you: it can see (or bind to) everything on the host's network and processes.",
		[]string{"# remove `network_mode: host` / `pid: host` and publish only the ports you need with -p 127.0.0.1:PORT:PORT"}, hostNS)
	add("docker.socket-mounted", High, "A container can control Docker itself",
		"Some containers have /var/run/docker.sock mounted inside (listed below).",
		"A program that can talk to the Docker socket can start a privileged container, which is root on the host.",
		[]string{"# remove the docker.sock volume, or put a socket proxy with read-only permissions in front of it"}, mounts)
	add("docker.public-db-port", High, "A database container is published to the internet",
		"Some containers publish a database or cache port on all interfaces (listed below).",
		"Docker adds its own firewall rules that bypass ufw, so these ports are open even when ufw says they are closed.",
		[]string{"# publish on localhost only, e.g. ports: [\"127.0.0.1:5432:5432\"] or docker run -p 127.0.0.1:5432:5432", "# or drop the published port and let apps reach it over a private Docker network"}, dbs)
	add("docker.unpinned-image", Low, "Containers use images that can change under you",
		"Some containers run an image with no version tag, or with :latest (listed below).",
		"The same name can give a different (or compromised) image the next time it is pulled, and you cannot tell what is running.",
		[]string{"# use a version tag, or better a digest: image: postgres:16.4@sha256:<digest>"}, unpinned)
	return r
}

// groupMembers returns the user names listed for a group in /etc/group.
func groupMembers(e *Env, group string) []string {
	for _, l := range strings.Split(e.Text("/etc/group"), "\n") {
		f := strings.Split(l, ":")
		if len(f) >= 4 && f[0] == group && f[3] != "" {
			return strings.Split(f[3], ",")
		}
	}
	return nil
}

func unpinnedImage(img string) bool {
	if strings.Contains(img, "@sha256:") {
		return false
	}
	last := img[strings.LastIndex(img, "/")+1:]
	return !strings.Contains(last, ":") || strings.HasSuffix(last, ":latest")
}
