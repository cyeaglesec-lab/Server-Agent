package agent

import (
	"context"
	"sync"
	"testing"
	"time"

	"darkeagle/internal/doctor"
)

func TestMetrics(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/proc/stat", "cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 50 0 50 400 0 0 0 0 0 0\ncpu1 50 0 50 400 0 0 0 0 0 0\nintr 1\n")
	write(t, root+"/proc/meminfo", "MemTotal:       2048000 kB\nMemFree:         100000 kB\nMemAvailable:   1536000 kB\nSwapTotal:       1000000 kB\nSwapFree:         750000 kB\n")
	write(t, root+"/proc/loadavg", "0.52 0.40 0.30 1/200 999\n")
	write(t, root+"/proc/uptime", "3600.55 7000.00\n")
	write(t, root+"/proc/net/dev", "Inter-|   Receive\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets\n"+
		"    lo: 9999 1 0 0 0 0 0 0 9999 1 0 0 0 0 0 0\n"+
		"  eth0: 1000 10 0 0 0 0 0 0 2000 10 0 0 0 0 0 0\n"+
		"vethab: 5555 10 0 0 0 0 0 0 5555 10 0 0 0 0 0 0\n")
	// only the real filesystem counts, once; the container layer, tmpfs and a path with a space do not
	write(t, root+"/proc/mounts", "/dev/sda1 / ext4 rw 0 0\n/dev/sda1 /again ext4 rw 0 0\ntmpfs /run tmpfs rw 0 0\noverlay /var/lib/docker/overlay2/x overlay rw 0 0\n/dev/sdb1 /my\\040disk ext4 rw 0 0\n")

	env := doctor.NewEnv()
	env.Root = root
	var mu sync.Mutex
	var got []Event
	h := &hostCtx{cfg: Config{Root: root, Poll: 30 * time.Millisecond}, env: env, logf: func(string, ...any) {}, emit: func(e Event) { mu.Lock(); got = append(got, e); mu.Unlock() }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.metrics(ctx); close(done) }()

	waitFor(t, "first reading", func() bool { mu.Lock(); defer mu.Unlock(); return len(got) >= 1 })
	write(t, root+"/proc/stat", "cpu  300 0 300 1000 0 0 0 0 0 0\ncpu0 150 0 150 500 0 0 0 0 0 0\ncpu1 150 0 150 500 0 0 0 0 0 0\n") // +400 busy, +200 idle
	write(t, root+"/proc/net/dev", "Inter-|\n face |\n  eth0: 4000 10 0 0 0 0 0 0 8000 10 0 0 0 0 0 0\n")
	waitFor(t, "second reading", func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, e := range got {
			if _, ok := e["cpuPercent"]; ok {
				return true
			}
		}
		return false
	})
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	first := got[0]
	if _, has := first["cpuPercent"]; has {
		t.Errorf("a rate needs two readings: %v", first)
	}
	if _, has := first["netRxBytesPerSec"]; has {
		t.Errorf("a rate needs two readings: %v", first)
	}
	if first["type"] != "host.metrics" || first["cores"] != 2 || first["load1"] != 0.5 || first["uptimeSeconds"] != int64(3600) {
		t.Errorf("basics: %v", first)
	}
	if first["memUsedPercent"] != 25.0 || first["memTotalMb"] != int64(2000) || first["swapUsedPercent"] != 25.0 {
		t.Errorf("memory is total minus MemAvailable (not MemFree): %v", first)
	}
	d, _ := first["disks"].([]map[string]any)
	if len(d) != 1 || d[0]["mount"] != "/" {
		t.Errorf("disks: %v", first["disks"])
	}
	var second Event
	for _, e := range got {
		if _, ok := e["cpuPercent"]; ok {
			second = e
			break
		}
	}
	if v, _ := second["cpuPercent"].(float64); v < 66 || v > 67 { // 400 busy of 600
		t.Errorf("cpu: %v", second["cpuPercent"])
	}
	if rx, _ := second["netRxBytesPerSec"].(int64); rx <= 0 { // only eth0 counted: lo and veth are not the machine's traffic
		t.Errorf("net: %v", second)
	}
}
