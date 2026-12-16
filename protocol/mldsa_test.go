package protocol

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// mldsaInput is a published test key of mldsa/input: its ACVP seed and the
// public key ACVP gives for it.
func mldsaInput(t testing.TB, name string) (seed, pub []byte) {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(string(read(t, "mldsa/input/"+name))), "\n")
	if len(lines) != 2 {
		t.Fatalf("mldsa/input/%s: %d lines, want the seed and the public key", name, len(lines))
	}
	seed, err := hex.DecodeString(lines[0])
	if err != nil {
		t.Fatal(err)
	}
	pub, err = hex.DecodeString(lines[1])
	if err != nil {
		t.Fatal(err)
	}
	return seed, pub
}

// mldsaKey is a vector mailbox's private key, read from its key file.
func mldsaKey(t testing.TB, mailbox string) *mldsa.PrivateKey {
	t.Helper()
	key, err := ParseMLDSAKey(read(t, "mldsa/"+mailbox+"/key.pem"))
	if err != nil {
		t.Fatalf("mldsa/%s/key.pem: %v", mailbox, err)
	}
	return key
}

// mldsaIdentity is a vector mailbox's identity, read from its document.
func mldsaIdentity(t testing.TB, mailbox string) *MLDSAIdentity {
	t.Helper()
	id, err := ParseMLDSAIdentity(read(t, "mldsa/"+mailbox+"/identity.doc"))
	if err != nil {
		t.Fatalf("mldsa/%s/identity.doc: %v", mailbox, err)
	}
	return id
}

// Each key of mldsa/input is an ACVP ML-DSA keyGen test case: crypto/mldsa
// derives from its seed the public key ACVP gives, and each mailbox's key
// file holds that seed, as OpenSSL wrote it and as Go writes it, byte for
// byte.
func TestMLDSAKeysAreACVPs(t *testing.T) {
	t.Parallel()
	for name, params := range map[string]mldsa.Parameters{"a.ml-dsa-87": mldsa.MLDSA87(), "b.ml-dsa-87": mldsa.MLDSA87(), "other.ml-dsa-65": mldsa.MLDSA65(), "other.ml-dsa-44": mldsa.MLDSA44()} {
		seed, pub := mldsaInput(t, name)
		key, err := mldsa.NewPrivateKey(params, seed)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(key.PublicKey().Bytes(), pub) {
			t.Errorf("%s: the seed gives another public key than ACVP's", name)
		}
	}
	for _, m := range []string{"a", "b"} {
		seed, _ := mldsaInput(t, m+".ml-dsa-87")
		key := mldsaKey(t, m)
		if !bytes.Equal(key.Bytes(), seed) {
			t.Errorf("mldsa/%s/key.pem holds another seed than its input", m)
		}
		file, err := MarshalMLDSAKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(file, read(t, "mldsa/"+m+"/key.pem")) {
			t.Errorf("mldsa/%s/key.pem: Go writes the key as other bytes than OpenSSL:\n%s", m, file)
		}
	}
}

// Each mailbox's identity document is "dromas-v1", LF and the DER
// SubjectPublicKeyInfo of its key, MLDSAIdentitySize bytes, and its address
// is the SHA-384 of the document; the key file is the document's key, and the
// other mailbox's is not.
func TestMLDSAVectorIdentities(t *testing.T) {
	t.Parallel()
	for m, other := range map[string]string{"a": "b", "b": "a"} {
		doc := read(t, "mldsa/"+m+"/identity.doc")
		id := mldsaIdentity(t, m)
		_, pub := mldsaInput(t, m+".ml-dsa-87")
		switch {
		case len(doc) != MLDSAIdentitySize:
			t.Errorf("%s: the document is %d bytes, not %d", m, len(doc), MLDSAIdentitySize)
		case !bytes.Equal(id.Document(), doc):
			t.Errorf("%s: Document is not the document", m)
		case id.Address().String() != strings.TrimSpace(string(read(t, "mldsa/"+m+"/address"))):
			t.Errorf("%s: the address is %s, the vector %s", m, id.Address(), read(t, "mldsa/"+m+"/address"))
		case !bytes.Equal(id.PublicKey().Bytes(), pub):
			t.Errorf("%s: the document's key is not ACVP's", m)
		}
		again, err := NewMLDSAIdentity(id.PublicKey())
		if err != nil || !bytes.Equal(again.Document(), doc) {
			t.Errorf("%s: NewMLDSAIdentity writes another document: %v", m, err)
		}
		if err := id.CheckKey(mldsaKey(t, m)); err != nil {
			t.Errorf("%s: its own key: %v", m, err)
		}
		if err := id.CheckKey(mldsaKey(t, other)); err == nil {
			t.Errorf("%s: %s's key is taken as its own", m, other)
		}
	}
	// Every document shares its first 32 bytes, the tag line and the DER
	// before the key (PROTOCOL.md §4.1).
	if a, b := read(t, "mldsa/a/identity.doc"), read(t, "mldsa/b/identity.doc"); !bytes.Equal(a[:32], b[:32]) || bytes.Equal(a[:33], b[:33]) {
		t.Error("the documents of A and B do not share exactly their first 32 bytes")
	}
}

// Each mldsa/identity/*.doc is refused: a well-formed SubjectPublicKeyInfo of
// another algorithm as ErrIdentityType (a server's unsupported_key_type), and
// every other as ErrIdentityFormat, never as a type the reader lacks.
func TestMLDSAVectorBadIdentities(t *testing.T) {
	t.Parallel()
	for _, f := range glob(t, "mldsa/identity/*.doc") {
		name := filepath.Base(f)
		doc := read(t, "mldsa/identity/"+name)
		id, err := ParseMLDSAIdentity(doc)
		if err == nil || id != nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		want := ErrIdentityFormat
		if strings.HasPrefix(name, "unsupported-") {
			want = ErrIdentityType
		}
		if !errors.Is(err, want) || errors.Is(err, ErrIdentityFormat) && errors.Is(err, ErrIdentityType) {
			t.Errorf("%s: %v, want it to wrap %v alone", name, err, want)
		}
	}
	// Controls: crypto/x509 reads each of these as an ML-DSA-87 key, so the
	// refusal is the one-encoding check's, not the library's. unused-bits
	// shifts the key a bit to the right; the others put an element after it.
	a := read(t, "mldsa/a/identity.doc")
	extra := append(bytes.Clone(a[len(IdentityTag)+1:]), 0x05, 0x00)
	extra[3] += 2 // the outer SEQUENCE's length, two longer
	for name, der := range map[string][]byte{
		"unused-bits.doc": read(t, "mldsa/identity/unused-bits.doc")[len(IdentityTag)+1:],
		"an element after the key, in its SEQUENCE": extra,
	} {
		pub, err := x509.ParsePKIXPublicKey(der)
		if k, ok := pub.(*mldsa.PublicKey); err != nil || !ok || k.Parameters() != mldsa.MLDSA87() {
			t.Errorf("%s: control: crypto/x509 does not read it as an ML-DSA-87 key: %v", name, err)
		}
		if _, err := ParseMLDSAIdentity(append([]byte(IdentityTag+"\n"), der...)); !errors.Is(err, ErrIdentityFormat) {
			t.Errorf("%s: %v, want ErrIdentityFormat", name, err)
		}
	}
	// parameters-null names id-ml-dsa-87: refused as malformed, not as
	// another type.
	var info spki
	if _, err := asn1.Unmarshal(read(t, "mldsa/identity/parameters-null.doc")[len(IdentityTag)+1:], &info); err != nil || !info.Algorithm.Algorithm.Equal(oidMLDSA87) {
		t.Errorf("parameters-null.doc: control: not a SubjectPublicKeyInfo of id-ml-dsa-87: %v", err)
	}
}

// Each mldsa/key/*.pem is refused with errKeyFile, whose words name the
// OpenSSL setting that writes the seed-only form; and so is each other form of
// a key file: a header, text after the block, a second block, another PEM
// type, and a PKCS #8 that crypto/x509 reads but that is not in its one
// encoding.
func TestMLDSAVectorBadKeyFiles(t *testing.T) {
	t.Parallel()
	for _, f := range glob(t, "mldsa/key/*.pem") {
		name := filepath.Base(f)
		key, err := ParseMLDSAKey(read(t, "mldsa/key/"+name))
		if err == nil || key != nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if !errors.Is(err, errKeyFile) || !strings.Contains(err.Error(), "ml-dsa.output_formats=seed-only") {
			t.Errorf("%s: %v", name, err)
		}
	}
	file := read(t, "mldsa/a/key.pem")
	block, _ := pem.Decode(file)
	// A PKCS #8 of version 1 with an element after the key, which
	// crypto/x509 reads as the same key, ignoring the element.
	var p8 struct {
		Version int
		Algo    pkix.AlgorithmIdentifier
		Key     []byte
		Extra   asn1.RawValue `asn1:"optional,tag:1"`
	}
	if _, err := asn1.Unmarshal(block.Bytes, &p8); err != nil {
		t.Fatal(err)
	}
	p8.Version, p8.Extra = 1, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, Bytes: []byte{0, 1}}
	v1, err := asn1.Marshal(p8)
	if err != nil {
		t.Fatal(err)
	}
	if k, err := x509.ParsePKCS8PrivateKey(v1); err != nil || !k.(*mldsa.PrivateKey).Equal(mldsaKey(t, "a")) {
		t.Errorf("control: crypto/x509 does not read the version 1 PKCS #8 as A's key: %v", err)
	}
	for name, f := range map[string][]byte{
		"a header":                    pem.EncodeToMemory(&pem.Block{Type: keyBlock, Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: block.Bytes}),
		"text after the block":        append(bytes.Clone(file), "x\n"...),
		"a second block":              append(bytes.Clone(file), file...),
		"another type":                pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: block.Bytes}),
		"a PKCS #8 of version 1":      pem.EncodeToMemory(&pem.Block{Type: keyBlock, Bytes: v1}),
		"DER, not PEM":                block.Bytes,
		"the public key, not the key": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: read(t, "mldsa/a/identity.doc")[len(IdentityTag)+1:]}),
	} {
		if key, err := ParseMLDSAKey(f); !errors.Is(err, errKeyFile) || key != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Control: the file A's key is in, read whole, is taken.
	if _, err := ParseMLDSAKey(file); err != nil {
		t.Errorf("control: mldsa/a/key.pem: %v", err)
	}
}

// mldsaSigned is the message a vector signature in mldsa/sig/ was made over:
// ok-<mailbox>-<message>.sig is over <message>.txt, and every bad-*.sig is
// A's over text.txt.
func mldsaSigned(t testing.TB, sig string) (mailbox string, message []byte) {
	t.Helper()
	name := strings.TrimSuffix(filepath.Base(sig), ".sig")
	if rest, ok := strings.CutPrefix(name, "ok-"); ok {
		m, msg, _ := strings.Cut(rest, "-")
		return m, read(t, "mldsa/sig/"+msg+".txt")
	}
	return "a", read(t, "mldsa/sig/text.txt")
}

// Each mldsa/sig/ok-*.sig verifies under its mailbox's identity, and under the
// other's not; each bad-*.sig is refused, the two of another length before
// they are verified (ErrMLDSASignatureSize). bad-context is a good signature
// with a context string that is not empty: crypto/mldsa verifies it with that
// context, so the empty context is what refuses it.
func TestMLDSAVectorSignatures(t *testing.T) {
	t.Parallel()
	ids := map[string]*MLDSAIdentity{"a": mldsaIdentity(t, "a"), "b": mldsaIdentity(t, "b")}
	for _, f := range glob(t, "mldsa/sig/*.sig") {
		name := filepath.Base(f)
		sig := read(t, "mldsa/sig/"+name)
		m, msg := mldsaSigned(t, f)
		err := VerifyMLDSA(ids[m].PublicKey(), msg, sig)
		switch {
		case strings.HasPrefix(name, "ok-"):
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			other := map[string]string{"a": "b", "b": "a"}[m]
			if err := VerifyMLDSA(ids[other].PublicKey(), msg, sig); !errors.Is(err, ErrMLDSASignature) {
				t.Errorf("%s under %s's key: %v", name, other, err)
			}
		case name == "bad-short.sig" || name == "bad-long.sig":
			if !errors.Is(err, ErrMLDSASignatureSize) {
				t.Errorf("%s: %v, want ErrMLDSASignatureSize", name, err)
			}
		default:
			if !errors.Is(err, ErrMLDSASignature) || errors.Is(err, ErrMLDSASignatureSize) {
				t.Errorf("%s: %v, want ErrMLDSASignature", name, err)
			}
		}
	}
	if err := mldsa.Verify(ids["a"].PublicKey(), read(t, "mldsa/sig/text.txt"), read(t, "mldsa/sig/bad-context.sig"), &mldsa.Options{Context: "dromas"}); err != nil {
		t.Errorf("control: bad-context.sig does not verify with its context: %v", err)
	}
}

// OpenSSL made the vector signatures deterministically (FIPS 204's
// deterministic variant, rnd all zero), and crypto/mldsa's
// SignDeterministic with the empty context gives the same bytes: two
// implementations agree on every one. A client signs hedged (SignMLDSA).
func TestMLDSAVectorSignaturesAreGos(t *testing.T) {
	t.Parallel()
	for _, f := range glob(t, "mldsa/sig/ok-*.sig") {
		m, msg := mldsaSigned(t, f)
		got, err := mldsaKey(t, m).SignDeterministic(msg, &mldsa.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, read(t, "mldsa/sig/"+filepath.Base(f))) {
			t.Errorf("%s: Go's deterministic signature differs from OpenSSL's", filepath.Base(f))
		}
	}
}

// SignMLDSA signs hedged, with the empty context: two signatures of one
// message differ, each verifies by VerifyMLDSA and by crypto/mldsa with the
// empty context, and neither with another. Neither side takes a key of
// another parameter set.
func TestSignMLDSA(t *testing.T) {
	t.Parallel()
	key := mldsaKey(t, "a")
	msg := []byte("dromas-v1 ML-DSA-87 test message\n")
	one, err := SignMLDSA(key, msg)
	if err != nil {
		t.Fatal(err)
	}
	two, err := SignMLDSA(key, msg)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(one, two) {
		t.Error("two signatures of one message are the same: signing is not hedged")
	}
	for _, sig := range [][]byte{one, two} {
		if len(sig) != MLDSASignatureSize {
			t.Errorf("a signature of %d bytes", len(sig))
		}
		if err := VerifyMLDSA(key.PublicKey(), msg, sig); err != nil {
			t.Error(err)
		}
		if err := mldsa.Verify(key.PublicKey(), msg, sig, nil); err != nil {
			t.Errorf("crypto/mldsa, the empty context: %v", err)
		}
		if err := mldsa.Verify(key.PublicKey(), msg, sig, &mldsa.Options{Context: "dromas"}); err == nil {
			t.Error("crypto/mldsa verifies it with a context that is not empty")
		}
	}
	seed, _ := mldsaInput(t, "other.ml-dsa-65")
	k65, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignMLDSA(k65, msg); !errors.Is(err, errNotMLDSA87) {
		t.Errorf("signed with an ML-DSA-65 key: %v", err)
	}
	if _, err := MarshalMLDSAKey(k65); !errors.Is(err, errNotMLDSA87) {
		t.Errorf("wrote an ML-DSA-65 key: %v", err)
	}
	sig65, err := k65.Sign(nil, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyMLDSA(k65.PublicKey(), msg, sig65); !errors.Is(err, errNotMLDSA87) {
		t.Errorf("verified under an ML-DSA-65 key: %v", err)
	}
}

// VerifyMLDSA is the one verifier: no other file in the module but a test
// calls crypto/mldsa's Verify, so each check it makes, the length first, is
// made of every signature.
func TestOnlyVerifyMLDSAVerifies(t *testing.T) {
	t.Parallel()
	root := ".."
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
		rel, _ := filepath.Rel(root, path)
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "mldsa" && sel.Sel.Name == "Verify" && rel != filepath.Join("protocol", "mldsa.go") {
				t.Errorf("%s: calls mldsa.Verify: a signature is verified only by protocol.VerifyMLDSA", rel)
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

// wycheproofSHA256 is the SHA-256 of mldsa/wycheproof/mldsa_87_verify_test.json,
// the file C2SP/wycheproof's testvectors_v1 holds at the commit
// testdata/vectors/README.md names.
const wycheproofSHA256 = "54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14"

// Every Wycheproof ML-DSA-87 verification test gets its verdict from
// VerifyMLDSA, the one verifier: each valid signature made with the empty
// context verifies, and each invalid one is refused, as is each signature
// made with a context string that is not empty, valid or not, since every
// signature here has the empty context. A key that is not 2,592 bytes is no
// key, and each of its tests is invalid.
func TestMLDSAWycheproof(t *testing.T) {
	t.Parallel()
	raw := read(t, "mldsa/wycheproof/mldsa_87_verify_test.json")
	if got := fmt.Sprintf("%x", sha256.Sum256(raw)); got != wycheproofSHA256 {
		t.Fatalf("mldsa_87_verify_test.json's SHA-256 is %s, not the one testdata/vectors/README.md names", got)
	}
	var file struct {
		Algorithm  string `json:"algorithm"`
		TestGroups []struct {
			PublicKey string `json:"publicKey"`
			Tests     []struct {
				TcID    int64   `json:"tcId"`
				Comment string  `json:"comment"`
				Msg     string  `json:"msg"`
				Sig     string  `json:"sig"`
				Ctx     *string `json:"ctx"`
				Result  string  `json:"result"`
			} `json:"tests"`
		} `json:"testGroups"`
	}
	if err := Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if file.Algorithm != "ML-DSA-87" {
		t.Fatalf("the file's algorithm is %q", file.Algorithm)
	}
	tests := 0
	for _, g := range file.TestGroups {
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), mustHex(t, g.PublicKey))
		for _, v := range g.Tests {
			tests++
			if v.Result != "valid" && v.Result != "invalid" {
				t.Errorf("tcId %d: a result of %q", v.TcID, v.Result)
				continue
			}
			valid := v.Result == "valid" && (v.Ctx == nil || *v.Ctx == "")
			if err != nil {
				if valid {
					t.Errorf("tcId %d (%s): the key is refused: %v", v.TcID, v.Comment, err)
				}
				continue
			}
			got := VerifyMLDSA(pub, mustHex(t, v.Msg), mustHex(t, v.Sig))
			if (got == nil) != valid {
				t.Errorf("tcId %d (%s): %s, ctx %v: VerifyMLDSA gives %v", v.TcID, v.Comment, v.Result, v.Ctx != nil, got)
			}
		}
	}
	if tests < 200 {
		t.Fatalf("%d tests read", tests)
	}
}
