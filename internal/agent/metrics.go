package agent

import (
	"context"
	"math"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// host.metrics: one reading a minute of how loaded the machine is. Numbers only: no process names, no paths other than
// mount points. CPU and network are rates, so they need two samples; the first reading leaves them out.

type cpuSample struct{ idle, total uint64 }

type netSample struct {
	rx, tx uint64
	at     time.Time
}

// realFS are the filesystems whose fullness matters. Everything else (tmpfs, overlay, proc, squashfs...) is noise.
var realFS = map[string]bool{"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true, "f2fs": true, "jfs": true, "reiserfs": true, "vfat": true, "exfat": true, "ntfs": true, "ntfs3": true}

var skipMountUnder = []string{"/var/lib/docker", "/var/lib/containers", "/var/lib/kubelet", "/snap", "/run", "/sys", "/proc", "/dev"}

const maxMounts = 8

func readCPU(h *hostCtx) (cpuSample, int, bool) {
	var s cpuSample
	cores, ok := 0, false
	for _, l := range h.env.Lines("/proc/stat") {
		f := strings.Fields(l)
		if len(f) == 0 || !strings.HasPrefix(f[0], "cpu") {
			continue
		}
		if f[0] != "cpu" {
			cores++
			continue
		}
		// user nice system idle iowait irq softirq steal (guest time is already inside user)
		for i := 1; i < len(f) && i <= 8; i++ {
			n, err := strconv.ParseUint(f[i], 10, 64)
			if err != nil {
				return s, 0, false
			}
			s.total += n
			if i == 4 || i == 5 {
				s.idle += n
			}
		}
		ok = true
	}
	return s, cores, ok
}

// meminfo returns kB values by key.
func meminfo(h *hostCtx) map[string]uint64 {
	m := map[string]uint64{}
	for _, l := range h.env.Lines("/proc/meminfo") {
		k, v, found := strings.Cut(l, ":")
		if !found {
			continue
		}
		if n, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64); err == nil {
			m[k] = n
		}
	}
	return m
}

func readNet(h *hostCtx) (rx, tx uint64, ok bool) {
	for _, l := range h.env.Lines("/proc/net/dev") {
		name, rest, found := strings.Cut(l, ":")
		if !found {
			continue
		}
		name = strings.TrimSpace(name)
		// virtual links would count the same bytes twice
		if name == "lo" || strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "br-") ||
			strings.HasPrefix(name, "virbr") || strings.HasPrefix(name, "cni") || strings.HasPrefix(name, "flannel") || strings.HasPrefix(name, "cali") {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 9 {
			continue
		}
		r, e1 := strconv.ParseUint(f[0], 10, 64)
		t, e2 := strconv.ParseUint(f[8], 10, 64)
		if e1 != nil || e2 != nil {
			continue
		}
		rx, tx, ok = rx+r, tx+t, true
	}
	return
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }
func pct(used, total float64) float64 {
	if total <= 0 {
		return 0
	}
	return math.Min(100, math.Max(0, round1(100*used/total)))
}

// disks lists the real filesystems (one entry per device) and how full each is.
func (h *hostCtx) disks() []map[string]any {
	seen := map[string]bool{}
	out := []map[string]any{}
	for _, l := range h.env.Lines("/proc/mounts") {
		f := strings.Fields(l)
		if len(f) < 3 || !realFS[f[2]] || seen[f[0]] || !isSafeMount(f[1]) {
			continue
		}
		seen[f[0]] = true
		var st syscall.Statfs_t
		if syscall.Statfs(h.cfg.Root+f[1], &st) != nil || st.Blocks == 0 {
			continue
		}
		total := float64(st.Blocks) * float64(st.Bsize)
		// Bavail is what a normal program can still use; the reserved blocks are not "free" to it
		used := total - float64(st.Bfree)*float64(st.Bsize)
		out = append(out, map[string]any{"mount": f[1], "usedPercent": pct(used, used+float64(st.Bavail)*float64(st.Bsize)), "totalGb": round1(total / (1 << 30))})
		if len(out) == maxMounts {
			break
		}
	}
	return out
}

func isSafeMount(p string) bool {
	if len(p) == 0 || len(p) > 256 || p[0] != '/' {
		return false
	}
	for _, r := range p {
		if r < 0x21 || r > 0x7e {
			return false // a space or an escaped name: skip rather than guess
		}
	}
	for _, u := range skipMountUnder {
		if p == u || strings.HasPrefix(p, u+"/") {
			return false
		}
	}
	return true
}

func (h *hostCtx) metrics(ctx context.Context) {
	var prevCPU cpuSample
	var havePrev bool
	var prevNet netSample
	every(ctx, h.cfg.step(time.Minute), func(bool) {
		now := time.Now()
		e := Event{}
		if cur, cores, ok := readCPU(h); ok {
			if cores > 0 {
				e["cores"] = cores
			}
			if havePrev && cur.total > prevCPU.total {
				e["cpuPercent"] = pct(float64((cur.total-prevCPU.total)-(cur.idle-prevCPU.idle)), float64(cur.total-prevCPU.total))
			}
			prevCPU, havePrev = cur, true
		}
		if f := strings.Fields(h.env.Text("/proc/loadavg")); len(f) > 0 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil && v >= 0 && v < 100000 {
				e["load1"] = round1(v)
			}
		}
		if f := strings.Fields(h.env.Text("/proc/uptime")); len(f) > 0 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil && v >= 0 {
				e["uptimeSeconds"] = int64(v)
			}
		}
		if m := meminfo(h); m["MemTotal"] > 0 {
			avail, ok := m["MemAvailable"]
			if !ok { // very old kernels
				avail = m["MemFree"] + m["Buffers"] + m["Cached"]
			}
			avail = min(avail, m["MemTotal"])
			e["memUsedPercent"] = pct(float64(m["MemTotal"]-avail), float64(m["MemTotal"]))
			e["memTotalMb"] = max(1, int64(m["MemTotal"]/1024))
			if m["SwapTotal"] > 0 {
				e["swapUsedPercent"] = pct(float64(m["SwapTotal"]-min(m["SwapFree"], m["SwapTotal"])), float64(m["SwapTotal"]))
			}
		}
		if d := h.disks(); len(d) > 0 {
			e["disks"] = d
		}
		if rx, tx, ok := readNet(h); ok {
			if !prevNet.at.IsZero() && rx >= prevNet.rx && tx >= prevNet.tx {
				if secs := now.Sub(prevNet.at).Seconds(); secs > 0 {
					e["netRxBytesPerSec"] = int64(float64(rx-prevNet.rx) / secs)
					e["netTxBytesPerSec"] = int64(float64(tx-prevNet.tx) / secs)
				}
			}
			prevNet = netSample{rx, tx, now}
		}
		h.emit(newEvent("host.metrics", now, e))
	})
}
