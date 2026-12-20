// Package update is `darkeagle update`: manual self-update from the project's GitHub releases.
// Nothing runs in the background; the user runs the command. The download is trusted only after
// the SHA-256 listed in SHA256SUMS matches AND SHA256SUMS carries a valid minisign signature from the
// release key built into this program.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"darkeagle/internal/agent"
)

const (
	Repo = "cyeaglesec-lab/Server-Agent"
	// ReleasePubKey is the public half of the release signing key (also the default in scripts/install.sh).
	ReleasePubKey = "RWQ5D4u++HK1LolYIlKGc8NVTqeFrQH0EAp2zwAG/c5he1xvmdiKWknP"
	maxBinary     = 64 << 20
)

type Options struct {
	Version string // the running version, e.g. "0.1.1"
	Check   bool   // only say whether a newer release exists
	Arch    string // runtime.GOARCH
	UID     int
	Exe     string // path of the running binary (symlinks resolved)
	Root    string // filesystem prefix, for tests
	Run     func(name string, args ...string) (string, error)
	Out     io.Writer

	// Tests only; the command line never sets these.
	APIURL, DownloadBase string
	PubKey               string
	HTTP                 *http.Client
}

var (
	tagRe = regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)$`)
	verRe = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)$`)
)

func parse(re *regexp.Regexp, s string) (v [3]int, ok bool) {
	m := re.FindStringSubmatch(s)
	if m == nil {
		return v, false
	}
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	return v, true
}

func less(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

func (o *Options) client() *http.Client {
	if o.HTTP != nil {
		return o.HTTP
	}
	return &http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if r.URL.Scheme != "https" {
			return errors.New("refusing a redirect to plain http")
		}
		return nil
	}}
}

func okURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("bad URL")
	}
	if u.Scheme == "https" || (u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost")) {
		return nil
	}
	return errors.New("only https downloads are allowed")
}

func (o *Options) get(ctx context.Context, raw string, max int64, w io.Writer) error {
	if err := okURL(raw); err != nil {
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", raw, nil)
	req.Header.Set("User-Agent", "darkeagle-update")
	req.Header.Set("Accept", "application/vnd.github+json, application/octet-stream")
	resp, err := o.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s answered HTTP %d", req.URL.Host, resp.StatusCode)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, max+1))
	if err == nil && n > max {
		err = errors.New("download is larger than allowed")
	}
	return err
}

func (o *Options) getBytes(ctx context.Context, raw string, max int64) ([]byte, error) {
	var b strings.Builder
	err := o.get(ctx, raw, max, &b)
	return []byte(b.String()), err
}

// Run does the update (or only the check). It returns an error for anything that stops it; "already up
// to date" is not an error.
func Run(ctx context.Context, o Options) error {
	say := func(f string, a ...any) { fmt.Fprintf(o.Out, f+"\n", a...) }
	api := o.APIURL
	if api == "" {
		api = "https://api.github.com/repos/" + Repo + "/releases/latest"
	}
	base := o.DownloadBase
	if base == "" {
		base = "https://github.com/" + Repo + "/releases/download"
	}
	keyText := o.PubKey
	if keyText == "" {
		keyText = ReleasePubKey
	}
	pk, err := ParsePublicKey(keyText)
	if err != nil {
		return err
	}

	body, err := o.getBytes(ctx, api, 1<<20)
	if err != nil {
		return fmt.Errorf("could not look up the latest release: %w", err)
	}
	var rel struct {
		Tag string `json:"tag_name"`
	}
	if json.Unmarshal(body, &rel) != nil || !tagRe.MatchString(rel.Tag) { // the tag ends up in a download URL: accept only vX.Y.Z
		return errors.New("the release lookup returned something unexpected; nothing was changed")
	}
	latest, _ := parse(tagRe, rel.Tag)
	cur, curOK := parse(verRe, o.Version)
	if !curOK {
		if o.Check {
			say("Latest release is %s. This build (%q) has no release number, so it cannot be compared.", rel.Tag, o.Version)
			return nil
		}
		return fmt.Errorf("this build (%q) has no release number, so it cannot tell whether %s is newer. Reinstall with the install script instead", o.Version, rel.Tag)
	}
	if !less(cur, latest) {
		say("Nothing to do: darkeagle %s is installed and the latest release is %s.", o.Version, rel.Tag)
		return nil
	}
	if o.Check {
		say("Update available: %s -> %s. Install it with: sudo darkeagle update", o.Version, strings.TrimPrefix(rel.Tag, "v"))
		return nil
	}
	if o.UID != 0 {
		return errors.New("updating needs root (it replaces /usr/local/bin/darkeagle and restarts the service). Run it again with sudo")
	}

	target := o.Exe
	if _, err := os.Stat(filepath.Join(o.Root, agent.BinaryPath)); err == nil {
		target = filepath.Join(o.Root, agent.BinaryPath) // the service runs this copy, whichever copy you ran the command from
	}
	asset := "darkeagle-linux-" + o.Arch
	if o.Arch != "amd64" && o.Arch != "arm64" {
		return fmt.Errorf("no release build for CPU %q (builds exist for amd64 and arm64)", o.Arch)
	}
	rbase := base + "/" + rel.Tag + "/"

	say("Downloading darkeagle %s ...", strings.TrimPrefix(rel.Tag, "v"))
	sums, err := o.getBytes(ctx, rbase+"SHA256SUMS", 64<<10)
	if err != nil {
		return fmt.Errorf("could not download SHA256SUMS: %w", err)
	}
	sig, err := o.getBytes(ctx, rbase+"SHA256SUMS.minisig", 4<<10)
	if err != nil {
		return fmt.Errorf("could not download SHA256SUMS.minisig: %w", err)
	}
	if err := Verify(pk, sums, string(sig)); err != nil {
		return fmt.Errorf("the signature on SHA256SUMS is not valid (%v); nothing was changed", err)
	}
	want := ""
	for _, l := range strings.Split(string(sums), "\n") {
		if f := strings.Fields(l); len(f) == 2 && strings.TrimPrefix(f[1], "*") == asset && len(f[0]) == 64 {
			want = strings.ToLower(f[0])
		}
	}
	if want == "" {
		return fmt.Errorf("SHA256SUMS has no entry for %s; nothing was changed", asset)
	}

	tmp, err := os.CreateTemp(filepath.Dir(target), ".darkeagle-update-*") // same directory, so the rename is atomic
	if err != nil {
		return fmt.Errorf("cannot write next to %s: %w", target, err)
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	h := sha256.New()
	err = o.get(ctx, rbase+asset, maxBinary, io.MultiWriter(tmp, h))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("could not download %s: %w", asset, err)
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return errors.New("the downloaded file does not match its SHA-256 in the signed list; nothing was changed")
	}
	if err := os.Chmod(tmp.Name(), 0o755); err != nil {
		return err
	}
	// it must at least start and say it is the version we expect
	if out, err := o.Run(tmp.Name(), "version"); err != nil || !strings.Contains(out, " "+strings.TrimPrefix(rel.Tag, "v")) {
		return fmt.Errorf("the new program did not report version %s (%q); nothing was changed", rel.Tag, strings.TrimSpace(out))
	}
	if err := os.Rename(tmp.Name(), target); err != nil {
		return fmt.Errorf("could not replace %s: %w", target, err)
	}
	say("Verified (SHA-256 and release signature) and replaced %s: %s -> %s", target, o.Version, strings.TrimPrefix(rel.Tag, "v"))

	if _, err := os.Stat(filepath.Join(o.Root, agent.UnitPath)); err != nil {
		say("The agent service is not installed on this machine, so there is nothing to restart.")
		return nil
	}
	// the new program knows the unit file it needs (new releases may add permissions), so it rewrites it
	if out, err := o.Run(target, "agent", "refresh-unit"); err != nil {
		say("Note: could not refresh the service file (%v %s); continuing.", err, strings.TrimSpace(out))
	}
	if out, err := o.Run("systemctl", "restart", agent.UnitName); err != nil {
		return fmt.Errorf("the program was updated but restarting the service failed: %v %s. Restart it with: sudo systemctl restart %s", err, strings.TrimSpace(out), agent.UnitName)
	}
	say("Restarted %s. Check it with: darkeagle agent status", agent.UnitName)
	return nil
}
