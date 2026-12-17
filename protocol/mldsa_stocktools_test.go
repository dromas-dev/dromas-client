package protocol

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// openSSLVersion is what "openssl version" prints first: the library's name
// and its major and minor version.
var openSSLVersion = regexp.MustCompile(`\A(\S+) ([0-9]+)\.([0-9]+)\.`)

// mldsaOpenSSL skips t unless the openssl on PATH is OpenSSL 3.5 or later,
// the first release with ML-DSA; LibreSSL, macOS's /usr/bin/openssl, has none.
func mldsaOpenSSL(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl is not installed")
	}
	out, err := exec.Command("openssl", "version").Output()
	m := openSSLVersion.FindSubmatch(out)
	if err != nil || m == nil {
		t.Fatalf("openssl version: %q, %v", out, err)
	}
	major, _ := strconv.Atoi(string(m[2]))
	minor, _ := strconv.Atoi(string(m[3]))
	if string(m[1]) != "OpenSSL" || major < 3 || major == 3 && minor < 5 {
		t.Skipf("this openssl has no ML-DSA, which OpenSSL 3.5 or later has: it is %s", bytes.TrimSpace(out))
	}
	t.Logf("%s", bytes.TrimSpace(out))
}

// TestMLDSAVectorsByOpenSSL checks the ML-DSA-87 vectors with OpenSSL, which
// this project did not write, so that each is FIPS 204's and RFC 9881's format
// and not this code's reading of it: openssl pkeyutl verifies every
// mldsa/sig/ok-* signature, with the empty context, under the key of its
// mailbox's identity document, and refuses it with one byte flipped and each
// mldsa/sig/bad-*; openssl reads each document's SubjectPublicKeyInfo and
// writes it back byte for byte, and gives each address from its document; and
// each key file goes from OpenSSL to Go and from Go to OpenSSL as the same
// PKCS #8, byte for byte, each side verifying what the other signs with it. Nothing from this
// package reads a vector here but where Go is the other side.
func TestMLDSAVectorsByOpenSSL(t *testing.T) {
	mldsaOpenSSL(t)
	dir, err := filepath.Abs(filepath.Join(vectors, "mldsa"))
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	run := func(t *testing.T, stdin []byte, args ...string) ([]byte, error) {
		t.Helper()
		cmd := exec.Command("openssl", args...)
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
	// write puts b in a file of its own for openssl, which reads a signed
	// message only from a file (pkeyutl -rawin refuses stdin).
	write := func(t *testing.T, name string, b []byte) string {
		t.Helper()
		p := filepath.Join(work, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// The SubjectPublicKeyInfo of a mailbox's identity document, cut from it
	// by its fixed tag line alone.
	spkiOf := func(t *testing.T, mailbox string) string {
		t.Helper()
		doc := file(t, mailbox+"/identity.doc")
		der, ok := bytes.CutPrefix(doc, []byte(IdentityTag+"\n"))
		if !ok {
			t.Fatalf("%s/identity.doc does not begin with its tag line", mailbox)
		}
		return write(t, mailbox+".spki", der)
	}
	verify := func(t *testing.T, spki, msg, sig string) error {
		t.Helper()
		_, err := run(t, nil, "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", spki, "-in", msg, "-sigfile", sig)
		return err
	}
	mailboxes := []string{"a", "b"}

	t.Run("signatures", func(t *testing.T) {
		keys := map[string]string{}
		for _, m := range mailboxes {
			keys[m] = spkiOf(t, m)
		}
		for _, s := range globIn(t, dir, "sig/*.sig") {
			name := filepath.Base(s)
			m, msg := mldsaSigned(t, s)
			msgFile := write(t, "msg", msg)
			sig := filepath.Join(dir, s)
			err := verify(t, keys[m], msgFile, sig)
			if !strings.HasPrefix(name, "ok-") {
				if err == nil {
					t.Errorf("%s: openssl verifies it", name)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			b := file(t, s)
			for _, i := range []int{0, len(b) / 2, len(b) - 1} {
				flipped := bytes.Clone(b)
				flipped[i] ^= 1
				if verify(t, keys[m], msgFile, write(t, "flipped", flipped)) == nil {
					t.Errorf("%s: openssl verifies it with byte %d flipped", name, i)
				}
			}
		}
	})

	t.Run("documents", func(t *testing.T) {
		for _, m := range mailboxes {
			spki := spkiOf(t, m)
			der, _ := os.ReadFile(spki) //nolint:gosec // written above
			again, err := run(t, nil, "pkey", "-pubin", "-inform", "DER", "-in", spki, "-outform", "DER")
			if err != nil || !bytes.Equal(again, der) {
				t.Errorf("%s: openssl does not write the document's SubjectPublicKeyInfo back as it is: %v", m, err)
			}
			text, err := run(t, nil, "pkey", "-pubin", "-inform", "DER", "-in", spki, "-noout", "-text")
			if err != nil || !bytes.Contains(text, []byte("ML-DSA-87")) {
				t.Errorf("%s: openssl does not read an ML-DSA-87 key: %v\n%s", m, err, text)
			}
			sum, err := run(t, file(t, m+"/identity.doc"), "dgst", "-sha384", "-binary")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := exec.LookPath("base32"); err != nil {
				t.Logf("%s: base32 is not installed, so the address is not made again", m)
				continue
			}
			cmd := exec.Command("base32")
			cmd.Stdin = bytes.NewReader(sum)
			b32, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			if got := "d_" + LowerASCII(strings.NewReplacer("\n", "", "=", "").Replace(string(b32))); got != strings.TrimSpace(string(file(t, m+"/address"))) {
				t.Errorf("%s: d_ and openssl's SHA-384 of identity.doc, in coreutils' base32, is %s", m, got)
			}
		}
	})

	t.Run("keys", func(t *testing.T) {
		msg := write(t, "text.txt", file(t, "sig/text.txt"))
		// seedOnly is the PKCS #8 openssl writes for the key file at path, in
		// its seed-only form, as DER: OpenSSL on Windows writes PEM with CRLF
		// line ends, so the key is compared, not its PEM text (that the PEM
		// files are byte for byte alike is TestMLDSAKeysAreACVPs').
		seedOnly := func(t *testing.T, path string) ([]byte, error) {
			t.Helper()
			return run(t, nil, "pkey", "-in", path, "-provparam", "ml-dsa.output_formats=seed-only", "-outform", "DER")
		}
		pkcs8 := func(t *testing.T, file []byte) []byte {
			t.Helper()
			block, _ := pem.Decode(file)
			if block == nil {
				t.Fatal("not PEM")
			}
			return block.Bytes
		}
		for _, m := range mailboxes {
			// OpenSSL to Go: the key file OpenSSL wrote is the one Go writes for
			// the key it reads there, and OpenSSL writes the same PKCS #8 for it.
			pemFile := filepath.Join(dir, m, "key.pem")
			key, err := ParseKey(file(t, m+"/key.pem"))
			if err != nil {
				t.Fatal(err)
			}
			if again, err := MarshalKey(key); err != nil || !bytes.Equal(again, file(t, m+"/key.pem")) {
				t.Errorf("%s: Go writes another key file than OpenSSL's: %v", m, err)
			}
			if again, err := seedOnly(t, pemFile); err != nil || !bytes.Equal(again, pkcs8(t, file(t, m+"/key.pem"))) {
				t.Errorf("%s: openssl writes another PKCS #8 for its key file: %v", m, err)
			}
			// Go verifies what OpenSSL signs with it, hedged.
			sig, err := run(t, nil, "pkeyutl", "-sign", "-rawin", "-inkey", pemFile, "-in", msg)
			if err != nil {
				t.Fatal(err)
			}
			if err := Verify(key.PublicKey(), file(t, "sig/text.txt"), sig); err != nil {
				t.Errorf("%s: Go refuses OpenSSL's signature: %v", m, err)
			}
		}
		// Go to OpenSSL: a key Go made and wrote is read by OpenSSL as the same
		// key, the public key and the key file alike, and each side verifies
		// what the other signs with it.
		key, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			t.Fatal(err)
		}
		goFile, err := MarshalKey(key)
		if err != nil {
			t.Fatal(err)
		}
		goKey := write(t, "go.pem", goFile)
		der, err := x509.MarshalPKIXPublicKey(key.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		pub, err := run(t, nil, "pkey", "-in", goKey, "-pubout", "-outform", "DER")
		if err != nil || !bytes.Equal(pub, der) {
			t.Errorf("openssl reads another public key from Go's key file: %v", err)
		}
		if again, err := seedOnly(t, goKey); err != nil || !bytes.Equal(again, pkcs8(t, goFile)) {
			t.Errorf("openssl writes another PKCS #8 for Go's key file: %v", err)
		}
		goSPKI := write(t, "go.spki", der)
		sig, err := Sign(key, file(t, "sig/text.txt"))
		if err != nil {
			t.Fatal(err)
		}
		if err := verify(t, goSPKI, msg, write(t, "go.sig", sig)); err != nil {
			t.Errorf("openssl refuses Go's signature: %v", err)
		}
		sig[len(sig)/2] ^= 1
		if verify(t, goSPKI, msg, write(t, "go.sig", sig)) == nil {
			t.Error("openssl verifies Go's signature with a byte flipped")
		}
		osig, err := run(t, nil, "pkeyutl", "-sign", "-rawin", "-inkey", goKey, "-in", msg)
		if err != nil {
			t.Fatal(err)
		}
		if err := Verify(key.PublicKey(), file(t, "sig/text.txt"), osig); err != nil {
			t.Errorf("Go refuses OpenSSL's signature with Go's key: %v", err)
		}
		// The form ParseKey refuses, OpenSSL's default, is A's key: the
		// setting the refusal names writes it as A's key file.
		if again, err := seedOnly(t, filepath.Join(dir, "key", "bad-seed-and-expanded.pem")); err != nil || !bytes.Equal(again, pkcs8(t, file(t, "a/key.pem"))) {
			t.Errorf("openssl does not write key/bad-seed-and-expanded.pem as A's key file: %v", err)
		}
	})
}
