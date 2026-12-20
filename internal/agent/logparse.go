package agent

import (
	"regexp"
	"strings"
	"time"
)

// Parsers for the few log lines we understand. They return only whitelisted fields; the rest of
// the line is dropped here and never stored or sent.

var (
	reSSHAccepted = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port \d+`)
	reSSHFailed   = regexp.MustCompile(`^Failed (\S+) for (invalid user )?(\S+) from (\S+) port \d+`)
	reSudoOK      = regexp.MustCompile(`^\s*(\S+) : (?:[^;]*; )*PWD=[^;]*; USER=(\S+) ; COMMAND=(.*)$`) // TTY is absent when sudo runs from cron, su or a script
	reSudoFail    = regexp.MustCompile(`^\s*(\S+) : (?:\d+ incorrect password attempts?|user NOT in sudoers|command not allowed)[^;]*(?:; TTY=[^;]*)?(?:; PWD=[^;]*)?(?:; USER=(\S+))?(?: ; COMMAND=(.*))?$`)
	reAccount     = regexp.MustCompile(`[^A-Za-z0-9_.@$-]`)
	reCmd         = regexp.MustCompile(`^[A-Za-z0-9_.+-]{1,64}$`)
)

var sshMethods = map[string]bool{"password": true, "publickey": true, "keyboard-interactive/pam": true, "hostbased": true, "gssapi-with-mic": true, "gssapi-keyex": true, "none": true}

func sshMethod(m string) string {
	switch {
	case m == "keyboard-interactive/pam" || m == "keyboard-interactive":
		return "keyboard-interactive"
	case strings.HasPrefix(m, "gssapi"):
		return "gssapi"
	case sshMethods[m]:
		return m
	}
	return "other"
}

func account(s string) string {
	s = reAccount.ReplaceAllString(s, "?")
	if len(s) > 64 {
		s = s[:64]
	}
	if s == "" {
		return "?"
	}
	return s
}

// parseSSH understands sshd's "Accepted ..." and "Failed ..." lines (sshd and, since OpenSSH 9.8, sshd-session).
func parseSSH(msg string) (Event, bool) {
	if m := reSSHAccepted.FindStringSubmatch(msg); m != nil {
		return Event{"outcome": "accepted", "method": sshMethod(m[1]), "user": account(m[2]), "userExists": true, "ip": ipOnly(m[3])}, true
	}
	if m := reSSHFailed.FindStringSubmatch(msg); m != nil {
		e := Event{"outcome": "failed", "method": sshMethod(m[1]), "user": account(m[3]), "userExists": true, "ip": ipOnly(m[4])}
		if m[2] != "" { // "invalid user": the name is not a local account, so it is never sent
			e["user"], e["userExists"] = "invalid", false
		}
		return e, true
	}
	return nil, false
}

func ipOnly(s string) string {
	if len(s) > 45 {
		return ""
	}
	return s
}

// parseSudo understands sudo's own log lines. Only the program name of the command is kept.
func parseSudo(msg string) (Event, bool) {
	// failures first: "3 incorrect password attempts ; TTY=..." would also fit the success pattern
	if m := reSudoFail.FindStringSubmatch(msg); m != nil {
		return sudoEvent("failure", m[1], m[2], m[3]), true
	}
	if m := reSudoOK.FindStringSubmatch(msg); m != nil {
		return sudoEvent("success", m[1], m[2], m[3]), true
	}
	return nil, false
}

func sudoEvent(outcome, user, target, cmd string) Event {
	e := Event{"outcome": outcome, "user": account(user)}
	if target != "" {
		e["targetUser"] = account(target)
	}
	if first := strings.Fields(cmd); len(first) > 0 {
		base := first[0][strings.LastIndex(first[0], "/")+1:]
		if reCmd.MatchString(base) {
			e["command"] = base
		}
	}
	return e
}

// splitSyslog splits "Dec 20 14:50:42 host sshd[123]: message" (also the ISO-time variant) into
// program, message and time (now if the line has no usable year).
func splitSyslog(line string, now time.Time) (prog, msg string, ts time.Time) {
	ts = now
	rest := line
	if i := strings.IndexByte(line, ' '); i > 0 {
		if t, err := time.Parse(time.RFC3339Nano, line[:i]); err == nil {
			ts, rest = t, line[i+1:]
		}
	}
	if rest == line && len(line) > 16 {
		rest = line[16:] // skip "Dec 20 14:50:42 "
	}
	f := strings.SplitN(rest, ": ", 2)
	if len(f) != 2 {
		return "", "", ts
	}
	head := strings.Fields(f[0])
	if len(head) < 2 {
		return "", "", ts
	}
	tag := head[len(head)-1]
	if i := strings.IndexByte(tag, '['); i > 0 {
		tag = tag[:i]
	}
	return tag, f[1], ts
}
