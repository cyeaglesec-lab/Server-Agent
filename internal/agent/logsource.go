package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strconv"
	"time"
)

// LogLine is one parsed-out log message: the program that wrote it, its text and its time.
type LogLine struct {
	Prog, Msg string
	TS        time.Time
}

// openLogs picks the source: an explicit file, else journald (if this user may read it), else
// /var/log/auth.log or /var/log/secure. It returns a channel of lines and a short description.
func openLogs(ctx context.Context, c Config, logf func(string, ...any)) (<-chan LogLine, string) {
	out := make(chan LogLine, 256)
	switch {
	case c.AuthLog != "":
		go tailFile(ctx, c.AuthLog, out)
		return out, "log file"
	case journalReadable():
		go followJournal(ctx, out, logf)
		return out, "journald"
	}
	for _, p := range []string{"/var/log/auth.log", "/var/log/secure"} {
		if _, err := os.Stat(c.Root + p); err == nil {
			go tailFile(ctx, c.Root+p, out)
			return out, p
		}
	}
	close(out)
	return out, ""
}

func journalReadable() bool {
	if _, err := exec.LookPath("journalctl"); err != nil {
		return false
	}
	return exec.Command("journalctl", "-n", "0", "-q").Run() == nil
}

// followJournal runs `journalctl -f -o json` for sshd and sudo only; it is restarted if it exits.
// (CGO is off, so there is no libsystemd; the subprocess is the supported way.)
func followJournal(ctx context.Context, out chan<- LogLine, logf func(string, ...any)) {
	defer close(out)
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, "journalctl", "-f", "-n", "0", "-o", "json", "-q",
			"-t", "sshd", "-t", "sshd-session", "-t", "sudo", "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,__REALTIME_TIMESTAMP")
		pipe, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err != nil {
			logf("journalctl failed to start: %v", err)
		} else {
			sc := bufio.NewScanner(pipe)
			sc.Buffer(make([]byte, 64<<10), 256<<10)
			for sc.Scan() {
				if l, ok := parseJournalJSON(sc.Bytes()); ok {
					select {
					case out <- l:
					case <-ctx.Done():
					}
				}
			}
			cmd.Wait()
		}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
	}
}

func parseJournalJSON(b []byte) (LogLine, bool) {
	var j struct {
		Msg  any    `json:"MESSAGE"`
		Prog string `json:"SYSLOG_IDENTIFIER"`
		TS   string `json:"__REALTIME_TIMESTAMP"`
	}
	if json.Unmarshal(b, &j) != nil {
		return LogLine{}, false
	}
	msg, ok := j.Msg.(string) // binary messages arrive as arrays: ignore
	if !ok || j.Prog == "" {
		return LogLine{}, false
	}
	ts := time.Now()
	if us, err := strconv.ParseInt(j.TS, 10, 64); err == nil {
		ts = time.UnixMicro(us)
	}
	return LogLine{Prog: j.Prog, Msg: msg, TS: ts}, true
}

// tailFile follows a plain log file from its current end, and reopens it after rotation.
func tailFile(ctx context.Context, path string, out chan<- LogLine) {
	defer close(out)
	var f *os.File
	var ino uint64
	var buf []byte
	var off int64
	first := true
	for ctx.Err() == nil {
		if f == nil {
			nf, err := os.Open(path)
			if err != nil {
				if !sleepCtx(ctx, time.Second) {
					return
				}
				continue
			}
			f = nf
			ino = inode(f)
			if first { // on start, only new lines count
				off, _ = f.Seek(0, io.SeekEnd)
			} else {
				off = 0
			}
			first = false
		}
		st, err := os.Stat(path)
		if err != nil || inode2(st) != ino || st.Size() < off { // rotated or truncated
			f.Close()
			f = nil
			continue
		}
		if st.Size() > off {
			chunk := make([]byte, min(int(st.Size()-off), 1<<20))
			n, _ := f.ReadAt(chunk, off)
			off += int64(n)
			buf = append(buf, chunk[:n]...)
			for {
				i := bytes.IndexByte(buf, '\n')
				if i < 0 {
					break
				}
				prog, msg, ts := splitSyslog(string(buf[:i]), time.Now())
				buf = buf[i+1:]
				if prog != "" {
					select {
					case out <- LogLine{prog, msg, ts}:
					case <-ctx.Done():
						return
					}
				}
			}
			if len(buf) > 1<<16 {
				buf = nil // a line this long is not ours
			}
			continue
		}
		if !sleepCtx(ctx, 300*time.Millisecond) {
			return
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}
