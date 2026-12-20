package agent

import (
	"regexp"
	"strings"
	"time"
)

// Parsers for the few log lines we understand. They return only whitelisted fields; the rest of
// the line is dropped here and never stored or sent.

var (
	reSSHAccepted = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port (\d+)`)
	reSSHFailed   = regexp.MustCompile(`^Failed (\S+) for (invalid user )?(\S+) from (\S+) port (\d+)`)
	reSSHInvalid  = regexp.MustCompile(`^Invalid user (\S+) from (\S+) port (\d+)`)
	reSSHClosed   = regexp.MustCompile(`^(?:Connection closed by|Disconnected from|Disconnecting) (invalid|authenticating) user (\S+) (\S+) port (\d+)`)
	reSSHMaxAuth  = regexp.MustCompile(`^(?:error: )?maximum authentication attempts exceeded for (invalid user )?(\S+) from (\S+) port (\d+)`)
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

type sshKind int

const (
	sshAccepted sshKind = iota
	sshAttempt          // "Failed <method> for ...": one real guess, counted every time
	sshInvalid          // "Invalid user ...": first line of a connection that names a non-existent account
	sshGaveUp           // closed or disconnected before login ("[preauth]"): the only trace key-only servers leave
)

func failed(method, user string, exists bool, ip string) Event {
	e := Event{"outcome": "failed", "method": method, "user": account(user), "userExists": exists, "ip": ipOnly(ip)}
	if !exists { // the name is not a local account, so it is never sent
		e["user"] = "invalid"
	}
	return e
}

// parseSSH understands sshd's login lines (sshd and, since OpenSSH 9.8, sshd-session). conn is "ip:port",
// which identifies one connection so that the several lines of one attempt can be counted once.
func parseSSH(msg string) (e Event, conn string, kind sshKind, ok bool) {
	if m := reSSHAccepted.FindStringSubmatch(msg); m != nil {
		return Event{"outcome": "accepted", "method": sshMethod(m[1]), "user": account(m[2]), "userExists": true, "ip": ipOnly(m[3])}, m[3] + ":" + m[4], sshAccepted, true
	}
	if m := reSSHFailed.FindStringSubmatch(msg); m != nil {
		return failed(sshMethod(m[1]), m[3], m[2] == "", m[4]), m[4] + ":" + m[5], sshAttempt, true
	}
	if m := reSSHInvalid.FindStringSubmatch(msg); m != nil {
		return failed("none", m[1], false, m[2]), m[2] + ":" + m[3], sshInvalid, true
	}
	if m := reSSHClosed.FindStringSubmatch(msg); m != nil && strings.HasSuffix(msg, "[preauth]") {
		return failed("none", m[2], m[1] == "authenticating", m[3]), m[3] + ":" + m[4], sshGaveUp, true
	}
	if m := reSSHMaxAuth.FindStringSubmatch(msg); m != nil {
		return failed("none", m[2], m[1] == "", m[3]), m[3] + ":" + m[4], sshGaveUp, true
	}
	return nil, "", 0, false
}

// sshDedup decides which parsed ssh lines become events, so one connection attempt is one failure
// (a password guess is still one failure each). Single goroutine, no lock.
type sshDedup struct {
	seen  map[string]sshConn
	swept time.Time
}

type sshConn struct {
	at      time.Time
	pending bool // an "Invalid user" line was counted; the first "Failed ..." line of that connection is the same attempt
}

func (d *sshDedup) keep(conn string, kind sshKind, now time.Time) bool {
	if d.seen == nil || len(d.seen) > 5000 { // shortcut: dropping the table at 5000 connections may double count a few lines, fine under attack volume
		d.seen = map[string]sshConn{}
	}
	if now.Sub(d.swept) > time.Minute { // forget connections older than 10 minutes
		for k, c := range d.seen {
			if now.Sub(c.at) > 10*time.Minute {
				delete(d.seen, k)
			}
		}
		d.swept = now
	}
	c, known := d.seen[conn]
	d.seen[conn] = sshConn{at: now}
	switch kind {
	case sshInvalid:
		d.seen[conn] = sshConn{at: now, pending: true}
		return !known
	case sshAttempt:
		return !c.pending
	case sshGaveUp:
		return !known
	}
	return true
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
