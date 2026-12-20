package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"darkeagle/internal/agent"
)

// The real v0.1.0 release files, signed with the real release key: proves our verifier agrees with minisign.
func TestVerifyRealRelease(t *testing.T) {
	sums, _ := os.ReadFile("testdata/v0.1.0.SHA256SUMS")
	sig, _ := os.ReadFile("testdata/v0.1.0.SHA256SUMS.minisig")
	pk, err := ParsePublicKey(ReleasePubKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(pk, sums, string(sig)); err != nil {
		t.Fatalf("real release does not verify: %v", err)
	}
	if Verify(pk, append(sums, ' '), string(sig)) == nil {
		t.Error("a changed SHA256SUMS verified")
	}
}

// One place to change the key is install.sh; the program's copy must not drift from it.
func TestKeyMatchesInstallScript(t *testing.T) {
	b, err := os.ReadFile("../../scripts/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), ":-"+ReleasePubKey+"}") {
		t.Error("scripts/install.sh has a different default public key")
	}
}

// minisign file format writer for tests (prehashed "ED" like minisign's default, or legacy "Ed").
func sign(priv ed25519.PrivateKey, id [8]byte, msg []byte, alg, trusted string) string {
	signed := msg
	if alg == "ED" {
		d := blake2b512(msg)
		signed = d[:]
	}
	s := ed25519.Sign(priv, signed)
	raw := append(append([]byte(alg), id[:]...), s...)
	g := ed25519.Sign(priv, append(append([]byte{}, s...), trusted...))
	return "untrusted comment: test\n" + base64.StdEncoding.EncodeToString(raw) + "\ntrusted comment: " + trusted + "\n" + base64.StdEncoding.EncodeToString(g) + "\n"
}

func keypair(t *testing.T) (ed25519.PrivateKey, [8]byte, string) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	id := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	return priv, id, base64.StdEncoding.EncodeToString(append(append([]byte("Ed"), id[:]...), pub...))
}

func TestVerifyFormats(t *testing.T) {
	priv, id, pubText := keypair(t)
	pk, _ := ParsePublicKey(pubText)
	msg := []byte("hello")
	for _, alg := range []string{"ED", "Ed"} {
		if err := Verify(pk, msg, sign(priv, id, msg, alg, "darkeagle 9.9.9")); err != nil {
			t.Errorf("%s: %v", alg, err)
		}
	}
	good := sign(priv, id, msg, "ED", "t")
	otherPriv, _, _ := keypair(t)
	if Verify(pk, msg, sign(otherPriv, id, msg, "ED", "t")) == nil {
		t.Error("signature by another key verified")
	}
	if Verify(pk, msg, strings.Replace(good, "\ntrusted comment: t\n", "\ntrusted comment: u\n", 1)) == nil {
		t.Error("changed trusted comment verified")
	}
	if Verify(pk, []byte("hellO"), good) == nil {
		t.Error("changed message verified")
	}
	other, otherID, _ := keypair(t)
	otherID[0] = 99
	if Verify(pk, msg, sign(other, otherID, msg, "ED", "t")) == nil {
		t.Error("different key id verified")
	}
	if Verify(pk, msg, "garbage") == nil {
		t.Error("garbage verified")
	}
}

type fakeRelease struct {
	srv       *httptest.Server
	priv      ed25519.PrivateKey
	pubText   string
	id        [8]byte
	tag       string
	binary    []byte
	sumsBad   bool // list a wrong hash
	sigWrong  bool // sign with another key
	downloads int
}

func newRelease(t *testing.T, tag string) *fakeRelease {
	priv, id, pubText := keypair(t)
	r := &fakeRelease{priv: priv, pubText: pubText, id: id, tag: tag, binary: []byte("#!/bin/sh\necho darkeagle new\n")}
	mux := http.NewServeMux()
	mux.HandleFunc("/api", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintf(w, `{"tag_name":%q}`, r.tag) })
	mux.HandleFunc("/dl/"+tag+"/darkeagle-linux-arm64", func(w http.ResponseWriter, _ *http.Request) { r.downloads++; w.Write(r.binary) })
	mux.HandleFunc("/dl/"+tag+"/darkeagle-linux-amd64", func(w http.ResponseWriter, _ *http.Request) { r.downloads++; w.Write(r.binary) })
	sums := func() []byte {
		h := sha256.Sum256(r.binary)
		x := hex.EncodeToString(h[:])
		if r.sumsBad {
			x = strings.Repeat("0", 64)
		}
		return []byte(x + "  darkeagle-linux-amd64\n" + x + "  darkeagle-linux-arm64\n")
	}
	mux.HandleFunc("/dl/"+tag+"/SHA256SUMS", func(w http.ResponseWriter, _ *http.Request) { w.Write(sums()) })
	mux.HandleFunc("/dl/"+tag+"/SHA256SUMS.minisig", func(w http.ResponseWriter, _ *http.Request) {
		k := r.priv
		if r.sigWrong {
			k, _, _ = keypair(t)
		}
		fmt.Fprint(w, sign(k, r.id, sums(), "ED", "darkeagle "+tag))
	})
	r.srv = httptest.NewServer(mux)
	t.Cleanup(r.srv.Close)
	return r
}

type env struct {
	opts  Options
	out   *bytes.Buffer
	calls []string
	exe   string
}

func newEnv(t *testing.T, r *fakeRelease, version string, uid int, service bool) *env {
	root := t.TempDir()
	e := &env{out: &bytes.Buffer{}}
	os.MkdirAll(filepath.Join(root, "usr/local/bin"), 0o755)
	e.exe = filepath.Join(root, agent.BinaryPath)
	os.WriteFile(e.exe, []byte("OLD"), 0o755)
	if service {
		os.MkdirAll(filepath.Join(root, "etc/systemd/system"), 0o755)
		os.WriteFile(filepath.Join(root, agent.UnitPath), []byte("unit"), 0o644)
	}
	e.opts = Options{Version: version, Arch: "amd64", UID: uid, Exe: e.exe, Root: root, Out: e.out,
		APIURL: r.srv.URL + "/api", DownloadBase: r.srv.URL + "/dl", PubKey: r.pubText,
		Run: func(name string, args ...string) (string, error) {
			e.calls = append(e.calls, name+" "+strings.Join(args, " "))
			if len(args) == 1 && args[0] == "version" {
				return "darkeagle " + strings.TrimPrefix(r.tag, "v") + "\n", nil
			}
			return "", nil
		}}
	return e
}

func content(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestUpdateInstallsVerifiedRelease(t *testing.T) {
	r := newRelease(t, "v0.2.0")
	e := newEnv(t, r, "0.1.1", 0, true)
	if err := Run(context.Background(), e.opts); err != nil {
		t.Fatal(err)
	}
	if content(t, e.exe) != string(r.binary) {
		t.Error("binary not replaced")
	}
	if st, _ := os.Stat(e.exe); st.Mode().Perm() != 0o755 {
		t.Errorf("mode %v", st.Mode())
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(e.exe), ".darkeagle-update-*"))
	if len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
	got := strings.Join(e.calls, "|")
	if !strings.Contains(got, "agent refresh-unit") || !strings.HasSuffix(got, "systemctl restart "+agent.UnitName) {
		t.Errorf("calls: %s", got)
	}
}

func TestUpdateRefusals(t *testing.T) {
	cases := []struct {
		name    string
		version string
		uid     int
		mod     func(*fakeRelease)
		wantErr string
		wantOut string
	}{
		{"equal version", "0.2.0", 0, nil, "", "Nothing to do"},
		{"older release", "0.3.0", 0, nil, "", "Nothing to do"},
		{"not root", "0.1.1", 1000, nil, "needs root", ""},
		{"bad checksum", "0.1.1", 0, func(r *fakeRelease) { r.sumsBad = true }, "SHA-256", ""},
		{"bad signature", "0.1.1", 0, func(r *fakeRelease) { r.sigWrong = true }, "signature", ""},
		{"unnumbered build", "dev", 0, nil, "no release number", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRelease(t, "v0.2.0")
			if c.mod != nil {
				c.mod(r)
			}
			e := newEnv(t, r, c.version, c.uid, true)
			err := Run(context.Background(), e.opts)
			if (c.wantErr == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.wantErr)) {
				t.Fatalf("err = %v, want %q", err, c.wantErr)
			}
			if !strings.Contains(e.out.String(), c.wantOut) {
				t.Errorf("output %q lacks %q", e.out.String(), c.wantOut)
			}
			if content(t, e.exe) != "OLD" {
				t.Error("binary was changed")
			}
			if len(e.calls) != 0 {
				t.Errorf("commands ran: %v", e.calls)
			}
		})
	}
}

func TestCheckChangesNothing(t *testing.T) {
	r := newRelease(t, "v0.2.0")
	e := newEnv(t, r, "0.1.1", 1000, true) // --check works without root
	e.opts.Check = true
	if err := Run(context.Background(), e.opts); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.out.String(), "Update available: 0.1.1 -> 0.2.0") || r.downloads != 0 || content(t, e.exe) != "OLD" {
		t.Errorf("out %q downloads %d", e.out.String(), r.downloads)
	}
}

func TestBadTagIsRejected(t *testing.T) {
	r := newRelease(t, "v0.2.0")
	r.tag = "../../evil"
	e := newEnv(t, r, "0.1.1", 0, true)
	if err := Run(context.Background(), e.opts); err == nil || !strings.Contains(err.Error(), "unexpected") {
		t.Errorf("err = %v", err)
	}
}

func TestWrongVersionFromNewBinary(t *testing.T) {
	r := newRelease(t, "v0.2.0")
	e := newEnv(t, r, "0.1.1", 0, true)
	e.opts.Run = func(string, ...string) (string, error) { return "darkeagle 0.0.1\n", nil }
	if err := Run(context.Background(), e.opts); err == nil || content(t, e.exe) != "OLD" {
		t.Errorf("err = %v", err)
	}
}
