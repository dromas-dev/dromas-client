package protocol

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/dromas-dev/dromas-client/internal/agetool"
)

// TestVectorsByToolsNotOurs checks the crypto and container vectors with
// tools this project did not write, so that each is the standard's format and
// not this code's reading of it (testdata/vectors/README.md, PROTOCOL.md §16):
// age decrypts the message with its prekey's published test identity to
// exactly its plaintext, and with another key not at all; head, tail and dd
// split that plaintext into the line and its signature; openssl verifies each
// signature of a statement, a pass, a revocation and a message under its
// signer's key, read from the identity document or from line 6 of the
// certificate, and with coreutils' base32 gives each address, "d_" and the
// SHA-384 of its identity document in lowercase base32 without padding.
// Nothing from this package reads a vector here.
func TestVectorsByToolsNotOurs(t *testing.T) {
	dir, err := filepath.Abs(vectors)
	if err != nil {
		t.Fatal(err)
	}
	tool := func(t *testing.T, name string) {
		t.Helper()
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("%s is not installed", name)
		}
	}
	run := func(t *testing.T, stdin []byte, name string, args ...string) ([]byte, error) {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		cmd.Stdin = bytes.NewReader(stdin)
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		if err := cmd.Run(); err != nil {
			return out.Bytes(), errors.New(strings.TrimSpace(errb.String() + " " + err.Error()))
		}
		return out.Bytes(), nil
	}
	file := func(t *testing.T, name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	address := func(t *testing.T, mailbox string) string {
		t.Helper()
		return strings.TrimSpace(string(file(t, mailbox+"/address")))
	}

	t.Run("addresses", func(t *testing.T) {
		tool(t, "openssl")
		tool(t, "base32")
		for _, doc := range globIn(t, dir, "*/identity.doc") {
			mailbox := filepath.Dir(doc)
			sum, err := run(t, file(t, mailbox+"/identity.doc"), "openssl", "dgst", "-sha384", "-binary")
			if err != nil {
				t.Fatal(err)
			}
			b32, err := run(t, sum, "base32")
			if err != nil {
				t.Fatal(err)
			}
			if got := "d_" + LowerASCII(strings.NewReplacer("\n", "", "=", "").Replace(string(b32))); got != address(t, mailbox) {
				t.Errorf("%s: d_ and openssl's SHA-384 of identity.doc, in base32, is %s, the address is %s", mailbox, got, address(t, mailbox))
			}
		}
	})

	t.Run("age", func(t *testing.T) {
		path, err := agetool.Path()
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", path)
		v, _ := run(t, nil, "age", "--version")
		t.Logf("age %s", strings.TrimSpace(string(v)))
		other := filepath.Join(t.TempDir(), "other.key")
		if _, err := run(t, nil, "age-keygen", "-pq", "-o", other); err != nil {
			t.Fatal(err)
		}
		if _, err := run(t, nil, "age", "-d", "-i", other, "message/a-to-b.age"); err == nil {
			t.Error("age decrypts message/a-to-b.age with another key")
		}
		out, err := run(t, nil, "age", "-d", "-i", "input/b-1.pq.key", "message/a-to-b.age")
		if err != nil {
			t.Fatalf("age -d: %v", err)
		}
		if !bytes.Equal(out, file(t, "message/a-to-b.plain")) {
			t.Error("age decrypts message/a-to-b.age to other bytes than its .plain")
		}
	})

	t.Run("split", func(t *testing.T) {
		tool(t, "head")
		tool(t, "tail")
		tool(t, "dd")
		line, err := run(t, nil, "head", "-n", "1", "message/a-to-b.plain")
		if err != nil {
			t.Fatal(err)
		}
		sig, err := run(t, nil, "dd", "if=message/a-to-b.sig", "bs=4627", "count=1")
		if err != nil {
			t.Fatal(err)
		}
		after, err := run(t, nil, "tail", "-c", "+"+strconv.Itoa(len(line)+1), "message/a-to-b.plain")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(line, file(t, "message/a-to-b.line")) || !bytes.HasPrefix(after, sig) || len(sig) != 4627 {
			t.Error("head, tail and dd do not split message/a-to-b.plain into its .line and the 4,627 bytes of its .sig")
		}
	})

	t.Run("openssl", func(t *testing.T) {
		mldsaOpenSSL(t)
		work := t.TempDir()
		write := func(t *testing.T, name string, b []byte) string {
			t.Helper()
			p := filepath.Join(work, name)
			if err := os.WriteFile(p, b, 0o600); err != nil {
				t.Fatal(err)
			}
			return p
		}
		// A key as openssl reads it: an identity's SubjectPublicKeyInfo, cut from
		// its document by the fixed tag line, or a working key's, line 6 of its
		// certificate.
		identity := func(t *testing.T, mailbox string) string {
			t.Helper()
			der, ok := bytes.CutPrefix(file(t, mailbox+"/identity.doc"), []byte(IdentityTag+"\n"))
			if !ok {
				t.Fatalf("%s/identity.doc does not begin with its tag line", mailbox)
			}
			return write(t, mailbox+".spki", der)
		}
		working := func(t *testing.T, cert string) string {
			t.Helper()
			lines := strings.Split(string(file(t, cert)), "\n")
			der, err := base64.StdEncoding.DecodeString(lines[len(lines)-2])
			if err != nil {
				t.Fatalf("%s: line 6 is not base64: %v", cert, err)
			}
			return write(t, strings.ReplaceAll(cert, "/", "-")+".spki", der)
		}
		verify := func(t *testing.T, key, msg, sig string, want bool) {
			t.Helper()
			_, err := run(t, nil, "openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", key, "-in", msg, "-sigfile", sig)
			if (err == nil) != want {
				t.Errorf("%s over %s: verified %v, want %v (%v)", sig, msg, err == nil, want, err)
			}
		}
		a, b := identity(t, "a"), identity(t, "b")
		aw, bw := working(t, "a/work.cert"), working(t, "b/work.cert")
		for _, c := range []struct {
			key, msg, sig string
			want          bool
		}{
			{a, "a/work.cert", "a/work.cert.sig", true},
			{b, "b/work.cert", "b/work.cert.sig", true},
			{aw, "a/prekey-1.txt", "a/prekey-1.txt.sig", true},
			{aw, "a/prekey-2.txt", "a/prekey-2.txt.sig", true},
			{b, "b/prekey-1.txt", "b/prekey-1.txt.sig", true},
			{aw, "a/pass.txt", "a/pass.sig", true},
			{b, "b/pass.txt", "b/pass.sig", true},
			{a, "a/revoke.txt", "a/revoke.sig", true},
			{a, "a/revoked-certs.txt", "a/revoked-certs.sig", true},
			{aw, "message/a-to-b.line", "message/a-to-b.sig", true},
			{a, "prekey/signed-by-the-identity.txt", "prekey/signed-by-the-identity.txt.sig", true},
			{bw, "prekey/b-signed-under-its-certificate.txt", "prekey/b-signed-under-its-certificate.txt.sig", true},
			{a, "revoked/ok-through-4.txt", "revoked/ok-through-4.sig", true},
			{a, "a/revoke.txt", "revoke/bad-by-a-working-key.sig", false},
			{a, "a/revoke.txt", "revoke/bad-flipped.sig", false},
			{aw, "a/revoke.txt", "revoke/bad-by-a-working-key.sig", true}, // control: a good signature, by another key
		} {
			verify(t, c.key, filepath.Join(dir, c.msg), filepath.Join(dir, c.sig), c.want)
		}
	})
}

func globIn(t *testing.T, dir, pattern string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, pattern))
	if err != nil || len(m) == 0 {
		t.Fatalf("no vectors match %s", pattern)
	}
	for i := range m {
		m[i], _ = filepath.Rel(dir, m[i])
	}
	return m
}
