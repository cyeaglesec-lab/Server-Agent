package doctor

import (
	"fmt"
	"testing"
	"time"
)

const aptOut = `Listing...
openssl/stable-security 3.0.11-1~deb12u2 arm64 [upgradable from: 3.0.9-1]
libc6/stable-security 2.36-9+deb12u4 arm64 [upgradable from: 2.36-9]
vim/stable 2:9.0.1378-2 arm64 [upgradable from: 2:9.0.1378-1]
`

func TestUpdatesDebian(t *testing.T) {
	deb := F{P: "/etc/os-release", C: "ID=debian\nPRETTY_NAME=\"Debian GNU/Linux 12\"\n"}
	auto := []F{{P: "/usr/bin/unattended-upgrade"}, {P: "/etc/apt/apt.conf.d/20auto-upgrades", C: "APT::Periodic::Unattended-Upgrade \"1\";\n"}}
	cases := []struct {
		name  string
		cmds  fakeCmds
		files []F
		want  []string
	}{
		{"two security updates, no auto", fakeCmds{"apt list --upgradable": aptOut}, nil, []string{"updates.security-pending", "updates.no-auto"}},
		{"nothing pending, auto on", fakeCmds{"apt list --upgradable": "Listing...\n"}, auto, nil},
		{"only non-security", fakeCmds{"apt list --upgradable": "Listing...\nvim/stable 1 arm64 [upgradable from: 0]\n"}, auto, nil},
		{"reboot required", fakeCmds{"apt list --upgradable": "Listing...\n"}, append([]F{{P: "/var/run/reboot-required"}}, auto...), []string{"updates.reboot-required"}},
		{"update-notifier fallback", nil, append([]F{{P: "/var/lib/update-notifier/updates-available", C: "12 updates can be applied immediately.\n3 of these updates are standard security updates.\n"}}, auto...), []string{"updates.security-pending"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			expect(t, checkUpdates(newEnv(t, 1000, c.cmds, append([]F{deb}, c.files...)...)), c.want...)
		})
	}
}

func TestUpdatesSeverityScalesWithCount(t *testing.T) {
	out := "Listing...\n"
	for i := 0; i < 10; i++ {
		out += fmt.Sprintf("pkg%d/jammy-security 1 amd64 [upgradable from: 0]\n", i)
	}
	r := checkUpdates(newEnv(t, 1000, fakeCmds{"apt list --upgradable": out}, F{P: "/etc/os-release", C: "ID=ubuntu\n"}))
	if sevOf(r, "updates.security-pending") != High {
		t.Fatalf("want high, got %v", ids(r))
	}
}

func TestUpdatesRHEL(t *testing.T) {
	rhel := F{P: "/etc/os-release", C: "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n"}
	adv := "RLSA-2024:1 Important/Sec. kernel-5.14\nRLSA-2024:2 Moderate/Sec. curl-7\n"
	r := checkUpdates(newEnv(t, 0, fakeCmds{"dnf -q --cacheonly updateinfo list --security": adv}, rhel))
	expect(t, r, "updates.security-pending", "updates.no-auto")
	if sevOf(r, "updates.security-pending") != High {
		t.Error("an Important advisory should be high")
	}
	r = checkUpdates(newEnv(t, 0, fakeCmds{"dnf -q --cacheonly updateinfo list --security": ""}, rhel))
	expect(t, r, "updates.no-auto")
}

func TestKernelAge(t *testing.T) {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	cases := map[string]bool{
		"Linux version 6.1.0-18-arm64 (debian-kernel@lists.debian.org) #1 SMP Debian 6.1.76-1 (2024-02-01)": true,
		"Linux version 5.14.0 (mockbuild@x) #1 SMP PREEMPT_DYNAMIC Tue Jan 23 14:59:35 UTC 2024":            true,
		"Linux version 6.8.0 (buildd@x) #52-Ubuntu SMP PREEMPT_DYNAMIC Fri Dec 12 10:00:00 UTC 2026":        false,
		"Linux version 6.1 with no date": false,
	}
	for v, old := range cases {
		e := newEnv(t, 1000, nil, F{P: "/etc/os-release", C: "ID=debian\n"}, F{P: "/proc/version", C: v})
		e.Now = now
		r := checkUpdates(e)
		if has(r, "updates.old-kernel") != old {
			t.Errorf("%q: old=%v, findings %v", v, old, ids(r))
		}
	}
}
