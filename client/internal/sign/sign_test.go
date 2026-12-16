package sign

import (
	"crypto/mldsa"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dromas-dev/dromas-client/protocol"
)

// Nothing in the module signs but this package: no other file outside
// protocol and sshsig, which make signatures for whoever holds a key, calls
// one of their signing functions, or a method that signs (an ssh.Signer's
// Sign or SignWithAlgorithm, a certificate's SignCert, an ML-DSA key's Sign
// or SignDeterministic). So a mailbox's keys sign only through Identity and
// Work, and every signature is refused once the mailbox is finished, however
// a new path reaches one. internal/forge signs as a test's operator does, as
// a _test.go file may, so it is read as one: no file but a test imports it.
func TestOnlySignSigns(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..", "..")
	signing := map[string][]string{
		"protocol": {"Sign", "NewCertificate", "SignRevocation", "SignRevokedCertificates", "NewPass", "SignEnvelope"},
		"sshsig":   {"Sign"},
	}
	methods := []string{"Sign", "SignWithAlgorithm", "SignCert", "SignDeterministic"}
	files := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			if slices.Contains([]string{".git", "testdata", "protocol", "sshsig", filepath.Join("client", "internal", "sign"), filepath.Join("internal", "forge")}, rel) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		files++
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		for _, im := range f.Imports {
			if im.Path.Value == `"github.com/dromas-dev/dromas-client/internal/forge"` {
				t.Errorf("%s: imports internal/forge, which only a test may", rel)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := c.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if pkg, ok := sel.X.(*ast.Ident); ok && slices.Contains(signing[pkg.Name], sel.Sel.Name) {
				t.Errorf("%s: calls %s.%s: a mailbox signs only through package sign", rel, pkg.Name, sel.Sel.Name)
			} else if slices.Contains(methods, sel.Sel.Name) {
				t.Errorf("%s: calls a method %s: a mailbox signs only through package sign", rel, sel.Sel.Name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 20 {
		t.Fatalf("read %d files: the walk found too few to have read the module", files)
	}
}

// Every signature the module makes is hedged (FIPS 204 §3.4): no file but a
// test, in any package, protocol and this one included, calls an ML-DSA key's
// SignDeterministic. The vectors are signed deterministically by OpenSSL, in
// testdata/vectors/generate.sh.
func TestNothingSignsDeterministically(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..", "..")
	files := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		files++
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "SignDeterministic" {
				rel, _ := filepath.Rel(root, path)
				t.Errorf("%s: names SignDeterministic: every signature is hedged", rel)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 20 {
		t.Fatalf("read %d files: the walk found too few to have read the module", files)
	}
}

// signers is every signer this package gives, answering finished, and every
// method of each that signs, by name: a method not listed here fails
// TestEverySignatureAsksTheMailbox.
func signers(t *testing.T, finished Finished) map[string]func() error {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	return signersOf(t, key, func() (*mldsa.PrivateKey, error) { return key, nil }, finished)
}

// signersOf is signers, with key as the identity's key, had from unlock.
func signersOf(t *testing.T, key *mldsa.PrivateKey, unlock Unlock, finished Finished) map[string]func() error {
	t.Helper()
	pid, err := protocol.NewIdentity(key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	// The key is had only for a mailbox that is not finished.
	id := NewIdentity(pid, func() (*mldsa.PrivateKey, error) {
		if err := finished(); err != nil {
			t.Errorf("the key was had for a finished mailbox: %v", err)
		}
		return unlock()
	}, finished)
	wkey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert, err := protocol.NewCertificate(pid, key, wkey.PublicKey(), 2, now, 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	work, err := NewWork(wkey, cert, finished)
	if err != nil {
		t.Fatal(err)
	}
	a := pid.Address()
	p := &protocol.Prekey{Address: a, Serial: 1}
	q := &protocol.Prekey{Address: a, Rank: 2, Serial: 1}
	r, err := protocol.NewRevokedCertificates(a, 1)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]func() error{
		"Identity.Certify":             func() error { _, err := id.Certify(wkey.PublicKey(), 3, now, 2*time.Hour); return err },
		"Identity.Revocation":          func() error { _, err := id.Revocation(a); return err },
		"Identity.RevokedCertificates": func() error { _, err := id.RevokedCertificates(r); return err },
		"Identity.Statement":           func() error { _, err := id.Statement(p); return err },
		"Identity.Message":             func() error { _, err := id.Message([]byte("x\n")); return err },
		"Identity.Pass":                func() error { _, _, err := id.Pass(a, "example.org", now); return err },
		"Work.Statement":               func() error { _, err := work.Statement(q); return err },
		"Work.Message":                 func() error { _, err := work.Message([]byte("x\n")); return err },
		"Work.Pass":                    func() error { _, _, err := work.Pass(a, "example.org", now); return err },
	}
}

// Every method of the two signers that signs is tried by the tests below:
// read from the types, so a new one is tried too. Each signs while the
// mailbox is not finished.
func TestEverySignatureAsksTheMailbox(t *testing.T) {
	t.Parallel()
	tried := signers(t, func() error { return nil })
	for _, typ := range []reflect.Type{reflect.TypeFor[*Identity](), reflect.TypeFor[*Work]()} {
		for i := range typ.NumMethod() {
			m := typ.Elem().Name() + "." + typ.Method(i).Name
			if !slices.Contains(NotSigning, typ.Method(i).Name) && tried[m] == nil {
				t.Errorf("%s is not tried", m)
			}
		}
	}
	for name, f := range tried {
		if err := f(); err != nil {
			t.Errorf("%s on a mailbox not finished: %v", name, err)
		}
	}
}

// Every signature is refused once the mailbox is finished, before anything
// is signed, by a signer made before it was: the mailbox is asked at each.
func TestAFinishedMailboxSignsNothing(t *testing.T) {
	t.Parallel()
	gone := errors.New("finished")
	var finished error
	for name, f := range signers(t, func() error { return finished }) {
		finished = gone
		if err := f(); !errors.Is(err, gone) {
			t.Errorf("%s on a finished mailbox: %v", name, err)
		}
		finished = nil
	}
}

// A key Unlock gives that is not the identity's own signs nothing: each
// signing method of Identity, read from the type
// (TestEverySignatureAsksTheMailbox), fails, and nothing is kept of the key.
func TestAnotherKeySignsNothingAsTheIdentity(t *testing.T) {
	t.Parallel()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	other, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	tried := 0
	for name, f := range signersOf(t, key, func() (*mldsa.PrivateKey, error) { return other, nil }, func() error { return nil }) {
		if !strings.HasPrefix(name, "Identity.") {
			continue
		}
		tried++
		if err := f(); err == nil {
			t.Errorf("%s with another key than the identity's: signed", name)
		}
	}
	if tried == 0 {
		t.Fatal("no method of Identity was tried")
	}
}

// A working key signs only under the certificate of its own key, and a
// statement only at its certificate's rank: the identity's statement at rank
// 0 alone.
func TestEachSignerSignsAtItsOwnRank(t *testing.T) {
	t.Parallel()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	pid, err := protocol.NewIdentity(key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	wkey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := protocol.NewCertificate(pid, key, wkey.PublicKey(), 7, time.Now(), 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	none := func() error { return nil }
	if _, err := NewWork(key, cert, none); err == nil {
		t.Error("a working key under another key's certificate was taken")
	}
	work, err := NewWork(wkey, cert, none)
	if err != nil {
		t.Fatal(err)
	}
	id := NewIdentity(pid, func() (*mldsa.PrivateKey, error) { return key, nil }, none)
	a := pid.Address()
	if _, err := work.Statement(&protocol.Prekey{Address: a, Rank: 0, Serial: 1}); err == nil {
		t.Error("a working key signed a statement at rank 0")
	}
	if _, err := id.Statement(&protocol.Prekey{Address: a, Rank: 7, Serial: 1}); err == nil {
		t.Error("the identity signed a statement at a certificate's rank")
	}
}
