package protocol

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

const vectors = "../testdata/vectors"

func read(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vectors, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func glob(t *testing.T, pattern string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(vectors, pattern))
	if err != nil {
		t.Fatal(err)
	}
	if len(m) == 0 {
		t.Fatalf("no vectors match %s", pattern)
	}
	return m
}

func vectorNow(t *testing.T) time.Time {
	t.Helper()
	now, err := ParseTime(strings.TrimSpace(string(read(t, "now"))))
	if err != nil {
		t.Fatal(err)
	}
	return now
}

// vectorKey is a published test key of mldsa/input: a mailbox's identity
// ("a", "b") or working key ("a-work", "b-work", "a-work-2"), made from its
// ACVP seed (TestMLDSAKeysAreACVPs holds each to ACVP's public key).
func vectorKey(t testing.TB, name string) *mldsa.PrivateKey {
	t.Helper()
	seed, _ := mldsaInput(t, name+".ml-dsa-87")
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// vectorSign is key's signature over m as generate.sh makes every one:
// ML-DSA-87's deterministic variant, which a client never makes
// (TestNothingSignsDeterministically) and a verifier cannot tell apart.
func vectorSign(t testing.TB, key *mldsa.PrivateKey, m []byte) []byte {
	t.Helper()
	sig, err := key.SignDeterministic(m, &mldsa.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func vectorIdentity(t testing.TB, mailbox string) *Identity {
	t.Helper()
	id, err := ParseIdentity(read(t, mailbox+"/identity.doc"))
	if err != nil {
		t.Fatalf("%s: %v", mailbox, err)
	}
	return id
}

// vectorThird is the third member of the envelope/ vectors' group: the
// address of mldsa/identity/unsupported-ml-dsa-65.doc, as any address may be.
func vectorThird(t testing.TB) Address {
	t.Helper()
	return AddressOf(read(t, "mldsa/identity/unsupported-ml-dsa-65.doc"))
}

// vectorRevokedCerts is the revocation of A's certificates that A's identity
// signed, which a reader of A holds (PROTOCOL.md §5.1, §10.2).
func vectorRevokedCerts(t testing.TB) *RevokedCertificates {
	t.Helper()
	a := vectorIdentity(t, "a")
	r, err := VerifyRevokedCertificates(a.Address(), a.Document(), read(t, "a/revoked-certs.txt"), read(t, "a/revoked-certs.sig"))
	if err != nil {
		t.Fatalf("a/revoked-certs: %v", err)
	}
	return r
}

// vectorHeld is the revocation of its certificates a reader holds for a
// vector mailbox: A's for A, and none for B.
func vectorHeld(t testing.TB, id *Identity) *RevokedCertificates {
	t.Helper()
	if id.Address() == vectorIdentity(t, "a").Address() {
		return vectorRevokedCerts(t)
	}
	return nil
}

// vectorRank is the serial of the vector mailboxes' certificates: the clock
// at ./now, one above A's revocation of its certificates.
func vectorRank(t testing.TB) uint64 {
	t.Helper()
	return vectorRevokedCerts(t).Through + 1
}

// vectorCert is the certificate kept as <stem>.cert and <stem>.cert.sig, its
// statement and its signature, or nil and nil where there is none.
func vectorCert(t testing.TB, stem string) (statement, signature []byte) {
	t.Helper()
	st, err := os.ReadFile(filepath.Join(vectors, stem+".cert"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return st, read(t, stem+".cert.sig")
}

// Each mailbox's identity document is its identity key's, as Go writes it,
// and its address is the document's: the same as mldsa/'s for its key.
func TestVectorIdentities(t *testing.T) {
	for _, m := range []string{"a", "b"} {
		id, err := NewIdentity(vectorKey(t, m).PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(id.Document(), read(t, m+"/identity.doc")) || len(id.Document()) != IdentitySize {
			t.Errorf("%s/identity.doc is not its key's document", m)
		}
		if strings.TrimSpace(string(read(t, m+"/address"))) != id.Address().String() {
			t.Errorf("%s/address is not its document's", m)
		}
		if !bytes.Equal(read(t, m+"/identity.doc"), read(t, "mldsa/"+m+"/identity.doc")) {
			t.Errorf("%s/identity.doc is not mldsa/%s's", m, m)
		}
	}
}

// Each mailbox's certificate is its identity's, of its working key, at the
// vectors' serial, and verifies; Go writes the same statement, and its
// identity's signature over it, signed as generate.sh signs it.
func TestVectorCertificates(t *testing.T) {
	now := vectorNow(t)
	for _, m := range []string{"a", "b"} {
		id := vectorIdentity(t, m)
		st, sig := vectorCert(t, m+"/work")
		c, err := CheckCertificate(id, st, sig, now)
		if err != nil {
			t.Fatalf("%s/work.cert: %v", m, err)
		}
		if c.Serial() != vectorRank(t) || !c.WorkingKey().Equal(vectorKey(t, m+"-work").PublicKey()) || !c.NotBefore().Equal(now.Add(-MaxSkew)) || c.Lifetime() != MaxCertificateLifetime {
			t.Errorf("%s/work.cert: serial %d from %v for %v", m, c.Serial(), c.NotBefore(), c.Lifetime())
		}
		made, err := NewCertificateStatement(id.Address(), vectorKey(t, m+"-work").PublicKey(), vectorRank(t), now, MaxCertificateLifetime)
		if err != nil || !bytes.Equal(made, st) {
			t.Errorf("%s/work.cert: Go writes another statement: %v\n%s", m, err, made)
		}
		if !bytes.Equal(vectorSign(t, vectorKey(t, m), st), sig) {
			t.Errorf("%s/work.cert.sig: not the identity's deterministic signature", m)
		}
	}
}

// Every cert/ vector gets its verdict for mailbox A at ./now (README.md):
// ok-* is taken, with the statement beside it, and bad-* refused, the
// certificate or the statement it signs, for what its name says.
func TestVectorCertificateRules(t *testing.T) {
	now, a := vectorNow(t), vectorIdentity(t, "a")
	want := map[string]error{
		"ok-begins-now":                       nil,
		"bad-another-tag":                     ErrCertificate,
		"bad-principal-another-mailbox":       ErrCertificate,
		"bad-serial-zero":                     ErrCertificate,
		"bad-serial-above-2-53":               ErrCertificate,
		"bad-serial-leading-zero":             ErrCertificate,
		"bad-signed-by-b":                     ErrCertificate,
		"bad-certifies-the-identity":          ErrCertificate,
		"bad-revoked":                         ErrRevokedSigner,
		"bad-ended":                           ErrCertificateEnded,
		"bad-not-begun":                       ErrCertificateNotBegun,
		"bad-runs-longer-than-the-maximum":    ErrCertificate,
		"bad-crlf":                            ErrCertificate,
		"bad-no-final-newline":                ErrCertificate,
		"bad-a-seventh-line":                  ErrCertificate,
		"bad-valid-after-not-a-time":          ErrCertificate,
		"bad-working-key-not-in-one-encoding": ErrCertificate,
		"bad-working-key-of-another-type":     ErrIdentityType,
		"bad-signature-flipped":               ErrCertificate,
	}
	files := glob(t, "cert/*.cert")
	if len(files) != len(want) {
		t.Errorf("%d cert/ vectors, want %d", len(files), len(want))
	}
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".cert")
		w, known := want[name]
		if !known {
			t.Errorf("%s: unknown vector", name)
			continue
		}
		st, sig := vectorCert(t, "cert/"+name)
		c, err := CheckCertificate(a, st, sig, now)
		if err == nil {
			err = Admits(vectorHeld(t, a), CertificateSigner(c))
		}
		if !errors.Is(err, w) || (w == nil) != (err == nil) {
			t.Errorf("%s: %v, want %v", name, err, w)
		}
		// The statement beside it, signed by its working key and naming its
		// serial as its signer's rank, gets the same verdict.
		_, by, err := VerifyPrekey(a, read(t, "cert/"+name+".txt"), read(t, "cert/"+name+".sig"), st, sig, now)
		if err == nil {
			err = Admits(vectorHeld(t, a), by)
		}
		if (w == nil) != (err == nil) {
			t.Errorf("%s: the statement under it: %v, want refused %v", name, err, w != nil)
		}
	}
	// Controls: bad-revoked is good by every rule but A's revocation, which
	// refuses it, and the identity signed each bad-* but bad-signed-by-b and
	// bad-signature-flipped, so the rule its name says is what refuses it.
	if st, sig := vectorCert(t, "cert/bad-revoked"); func() error { _, err := CheckCertificate(a, st, sig, now); return err }() != nil {
		t.Error("control: cert/bad-revoked is refused before A's revocation of its certificates")
	}
	for name := range want {
		if name == "bad-signed-by-b" || name == "bad-signature-flipped" {
			continue
		}
		if st, sig := vectorCert(t, "cert/"+name); Verify(a.PublicKey(), st, sig) != nil {
			t.Errorf("control: cert/%s.cert.sig is not A's identity's signature over it", name)
		}
	}
}

func TestVectorRevokedCerts(t *testing.T) {
	a := vectorIdentity(t, "a")
	r := vectorRevokedCerts(t)
	if r.Through != vectorRank(t)-1 || !r.Revokes(vectorRank(t)-1) || r.Revokes(vectorRank(t)) {
		t.Errorf("a/revoked-certs: through %d", r.Through)
	}
	if !bytes.Equal(vectorSign(t, vectorKey(t, "a"), r.Statement()), read(t, "a/revoked-certs.sig")) {
		t.Error("a/revoked-certs.sig is not the identity's deterministic signature")
	}
	if _, err := VerifyRevokedCertificates(a.Address(), a.Document(), read(t, "a/revoked-certs.txt"), read(t, "a/prekey-1.txt.sig")); err == nil {
		t.Error("a working key's signature was taken as A's revocation of its certificates")
	}
}

// vectorPrekey verifies prekey/<name> or another statement for its mailbox,
// with the certificate beside it where one is: <stem>.cert.
func vectorPrekey(t *testing.T, id *Identity, stem, file, sig string, now time.Time) (*Prekey, *Signer, error) {
	t.Helper()
	cst, csig := vectorCert(t, stem)
	return VerifyPrekey(id, read(t, file), read(t, sig), cst, csig, now)
}

func TestVectorPrekeys(t *testing.T) {
	now := vectorNow(t)
	a, b := vectorIdentity(t, "a"), vectorIdentity(t, "b")
	for _, v := range []struct {
		id     *Identity
		stem   string // where the certificate beside it is, if any
		file   string
		serial uint64
		rank   uint64
	}{
		{a, "a/work", "a/prekey-1.txt", 1, vectorRank(t)},
		{a, "a/work", "a/prekey-2.txt", 2, vectorRank(t)},
		{a, "prekey/outlives-its-certificate", "prekey/outlives-its-certificate.txt", 1, vectorRank(t) + 1},
		{b, "b/none", "b/prekey-1.txt", 1, 0},
		{a, "prekey/signed-by-the-identity", "prekey/signed-by-the-identity.txt", 1, 0},
		{b, "prekey/b-signed-under-its-certificate", "prekey/b-signed-under-its-certificate.txt", 1, vectorRank(t)},
	} {
		p, signer, err := vectorPrekey(t, v.id, v.stem, v.file, v.file+".sig", now)
		if err != nil {
			t.Errorf("%s: %v", v.file, err)
			continue
		}
		if p.Rank != v.rank || p.Serial != v.serial || p.Type() != PostQuantum || p.Expired(now) || p.CheckLifetime(now) != nil || signer.Rank() != v.rank || signer.Identity() != (v.rank == 0) {
			t.Errorf("%s: serial %d type %s expired %v lifetime %v rank %d", v.file, p.Serial, p.Type(), p.Expired(now), p.CheckLifetime(now), signer.Rank())
		}
		if err := Admits(vectorHeld(t, v.id), signer); err != nil {
			t.Errorf("%s, with what a reader holds of its mailbox: %v", v.file, err)
		}
		if !bytes.Equal(p.Statement(), read(t, v.file)) {
			t.Errorf("%s: Statement does not reproduce the file", v.file)
		}
		cst, _ := vectorCert(t, v.stem)
		o, err := PrekeyOrder(read(t, v.file), cst)
		if err != nil || o.Rank != v.rank || o.Serial != v.serial {
			t.Errorf("%s: PrekeyOrder %+v, %v", v.file, o, err)
		}
		// A certificate's statement is checked at the verifier's clock: once its
		// certificate has ended, it no longer verifies.
		if cert := signer.Certificate(); cert != nil {
			if _, _, err := vectorPrekey(t, v.id, v.stem, v.file, v.file+".sig", cert.NotAfter()); !errors.Is(err, ErrCertificateEnded) {
				t.Errorf("%s: verified after its certificate ended: %v", v.file, err)
			}
		}
	}
	if _, _, err := vectorPrekey(t, b, "a/work", "a/prekey-1.txt", "a/prekey-1.txt.sig", now); err == nil {
		t.Error("B accepted A's prekey")
	}
	// Go signs the same bytes, as generate.sh does.
	if !bytes.Equal(vectorSign(t, vectorKey(t, "a-work"), read(t, "a/prekey-1.txt")), read(t, "a/prekey-1.txt.sig")) {
		t.Error("a/prekey-1.txt.sig is not A's working key's deterministic signature")
	}
	// (c, p): a statement under A's later certificate passes A's prekey-2,
	// whose serial is higher under an earlier certificate.
	later, _ := PrekeyOrder(read(t, "prekey/outlives-its-certificate.txt"), read(t, "prekey/outlives-its-certificate.cert"))
	two, _ := PrekeyOrder(read(t, "a/prekey-2.txt"), read(t, "a/work.cert"))
	if !two.Less(later) || later.Less(two) {
		t.Errorf("(%d, %d) does not pass (%d, %d)", later.Rank, later.Serial, two.Rank, two.Serial)
	}
	// And A's identity's statement stands below every one under a
	// certificate, so a sender that holds one of those refuses it.
	own, _ := PrekeyOrder(read(t, "prekey/signed-by-the-identity.txt"), nil)
	one, _ := PrekeyOrder(read(t, "a/prekey-1.txt"), read(t, "a/work.cert"))
	if own.Rank != 0 || !own.Less(one) || one.Less(own) {
		t.Errorf("(%d, %d) does not stand below (%d, %d)", own.Rank, own.Serial, one.Rank, one.Serial)
	}
	// A statement may outlive the certificate it is signed under.
	_, signer, _ := vectorPrekey(t, a, "prekey/outlives-its-certificate", "prekey/outlives-its-certificate.txt", "prekey/outlives-its-certificate.txt.sig", now)
	if p, _ := ParsePrekey(read(t, "prekey/outlives-its-certificate.txt")); signer == nil || p == nil || !p.NotAfter.After(signer.Certificate().NotAfter()) {
		t.Error("control: prekey/outlives-its-certificate does not outlive its certificate")
	}
}

// Every prekey/ vector gets its verdict for the mailbox it names, A unless
// the name says otherwise, with what a reader holds of that mailbox.
func TestVectorBadPrekeys(t *testing.T) {
	now := vectorNow(t)
	a, b := vectorIdentity(t, "a"), vectorIdentity(t, "b")
	// These fail at the signature or its certificate; every other bad-* is
	// well signed, so its format is what refuses it.
	signature := map[string]bool{"bad-signature-over-another-statement": true, "bad-signed-by-b": true, "bad-signed-by-a-working-key-with-no-certificate": true}
	// These are good in every way but that their rank is not their signer's:
	// each parses, and its signature verifies under the key beside it.
	rank := map[string]bool{"bad-rank-too-high": true, "bad-rank-too-low": true, "bad-rank-0-under-a-certificate": true, "bad-rank-a-certificate-s-by-the-identity": true, "bad-rank-under-another-certificate": true}
	// These verify, each for its own mailbox (TestVectorPrekeys).
	taken := map[string]*Identity{
		"signed-by-the-identity":         a,
		"b-signed-under-its-certificate": b,
	}
	for _, f := range glob(t, "prekey/*.txt") {
		name := strings.TrimSuffix(filepath.Base(f), ".txt")
		stem := "prekey/" + name
		st, _ := os.ReadFile(f)
		sig, _ := os.ReadFile(f + ".sig")
		cst, csig := vectorCert(t, stem)
		id := a
		if mailbox, ok := taken[name]; ok {
			id = mailbox
		}
		p, signer, err := VerifyPrekey(id, st, sig, cst, csig, now)
		switch {
		case taken[name] != nil:
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			delete(taken, name)
		case strings.HasPrefix(name, "bad-"):
			if err == nil {
				t.Errorf("%s: accepted, signed by rank %d", name, signer.Rank())
			}
			if !signature[name] {
				// The signature verifies under the key that made it: the
				// certificate's working key beside it, or the identity's.
				key := a.PublicKey()
				if cst != nil {
					k, kerr := CertificateKey(cst)
					if kerr != nil {
						t.Fatalf("%s: %v", name, kerr)
					}
					key = k
				}
				if err := Verify(key, st, sig); err != nil {
					t.Errorf("%s: control: the signature itself fails: %v", name, err)
				}
			}
			if rank[name] {
				if _, perr := ParsePrekey(st); perr != nil {
					t.Errorf("%s: control: its rank is not all that is wrong with it: %v", name, perr)
				}
				if _, _, err := VerifyPrekeyRecord(a, st, sig, cst, csig); err == nil {
					t.Errorf("%s: VerifyPrekeyRecord takes it", name)
				}
				delete(rank, name)
			}
		case name == "expired":
			if err != nil || !p.Expired(now) || p.CheckLifetime(now) == nil {
				t.Errorf("%s: want valid and expired: %v", name, err)
			}
		case name == "longest":
			if err != nil || p.Expired(now) || p.CheckLifetime(now) != nil || !p.NotAfter.Equal(now.Add(MaxPrekeyLifetime)) {
				t.Errorf("%s: want valid, not expired, and the longest a server takes: %v", name, err)
			}
		case name == "too-long":
			if err != nil || p.Expired(now) || p.CheckLifetime(now) == nil || !p.NotAfter.Equal(now.Add(MaxPrekeyLifetime+time.Second)) {
				t.Errorf("%s: want valid, not expired, and refused for publishing: %v", name, err)
			}
		case name == "outlives-its-certificate": // TestVectorPrekeys
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
		case strings.HasPrefix(name, "unsupported-type"): // good in every other way: refused with its own error, never as one that does not verify
			if _, perr := ParsePrekey(st); !errors.Is(err, ErrPrekeyType) || !errors.Is(perr, ErrPrekeyType) {
				t.Errorf("%s: %v, and parsed %v, want ErrPrekeyType", name, err, perr)
			}
		default:
			t.Errorf("%s: unknown vector", name)
		}
		// No prekey/ vector is refused by what a reader holds of its mailbox:
		// the certificate at A's revocation is cert/'s.
		if signer != nil && Admits(vectorHeld(t, id), signer) != nil {
			t.Errorf("%s: its signer is refused with what a reader holds of its mailbox: %v", name, Admits(vectorHeld(t, id), signer))
		}
	}
	for name := range taken {
		t.Errorf("prekey/%s is missing", name)
	}
	for name := range rank {
		t.Errorf("prekey/%s is missing", name)
	}
}

// A statement shown under another certificate of the same working key than
// the one it names is refused for its rank: A's statement under its
// certificate, shown under a later certificate of that key, would stand above
// A's prekey-2. And a rank of another form is refused for its form, though it
// reads as its signer's number.
func TestAPrekeyStatementNamesItsSignersRank(t *testing.T) {
	now := vectorNow(t)
	a := vectorIdentity(t, "a")
	st, sig := read(t, "prekey/bad-rank-under-another-certificate.txt"), read(t, "prekey/bad-rank-under-another-certificate.txt.sig")
	cst, csig := vectorCert(t, "prekey/bad-rank-under-another-certificate")
	if _, _, err := VerifyPrekey(a, st, sig, cst, csig, now); err == nil || !strings.Contains(err.Error(), "rank") {
		t.Errorf("a statement under another certificate than its rank names: %v", err)
	}
	// Control: under the certificate it names, it verifies.
	if _, _, err := vectorPrekey(t, a, "a/work", "prekey/bad-rank-under-another-certificate.txt", "prekey/bad-rank-under-another-certificate.txt.sig", now); err != nil {
		t.Errorf("control: under its own certificate: %v", err)
	}
	for _, name := range []string{"bad-rank-leading-zero", "bad-rank-0-written-twice"} {
		if _, _, err := vectorPrekey(t, a, "prekey/"+name, "prekey/"+name+".txt", "prekey/"+name+".txt.sig", now); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

func TestAPrekeyOfATypeThisClientLacks(t *testing.T) {
	unknown := strings.Split(string(read(t, "prekey/unsupported-type.txt")), "\n")[4]
	x25519 := strings.TrimSpace(string(read(t, "input/other.x25519")))
	for key, hrp := range map[string]string{
		strings.TrimSpace(string(read(t, "input/a-1.pq"))): "age1pq",
		x25519:  "age",
		unknown: "age1nosuchtype",
		"abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw": "abcdef", // BIP 173's own
		bech32Of("age1nosuchtype", "qq"):                "age1nosuchtype",
		bech32Of("age1nosuchtype", ""):                  "age1nosuchtype",
	} {
		if got, ok := bech32HRP(key); !ok || got != hrp {
			t.Errorf("%s: %q, %v, want %q", key, got, ok, hrp)
		}
	}
	for _, key := range []string{
		strings.ToUpper(unknown), // Bech32, but not as age writes it
		"age1NOSUCHTYPE" + unknown[len("age1nosuchtype"):],
		unknown[:len(unknown)-1] + "q", // the checksum
		unknown + "q",
		bech32Of("age1nosuchtype", "q"),  // five bits left over
		bech32Of("age1nosuchtype", "qp"), // two left over, not zero
		bech32Of("age1nosuchtype", "qb"), // b is not in the alphabet
		"age1nosuchtype1qqqqq", "1qqqqqqqq", "", "age1pq",
	} {
		if hrp, ok := bech32HRP(key); ok {
			t.Errorf("%s: taken, as %q", key, hrp)
		}
	}
	for key, want := range map[string]error{
		unknown:                        ErrPrekeyType,
		x25519:                         ErrPrekeyType,
		bech32Of("agefoo", "qq"):       ErrPrekeyType,
		bech32Of("age1nosuchtype", ""): ErrPrekeyType,
		bech32Of("age", "qq"):          ErrPrekeyType, // X25519's, which is no prekey type
		bech32Of("age1pq", "qq"):       nil,           // the prekey type, and not a key of it
		bech32Of("nosuchtype", "qq"):   nil,           // Bech32, and no age recipient
		strings.ToUpper(unknown):       nil,
	} {
		err := checkRecipient(&Prekey{Key: key})
		if err == nil || errors.Is(err, ErrPrekeyType) != (want != nil) {
			t.Errorf("%s: %v, want ErrPrekeyType: %v", key, err, want != nil)
		}
	}

	// The type is asked last: the same key in a statement that names another
	// mailbox, or that breaks its form, is a statement that does not verify.
	now := vectorNow(t)
	a, b := vectorIdentity(t, "a"), vectorIdentity(t, "b")
	w := vectorKey(t, "a-work")
	cst, csig := vectorCert(t, "a/work")
	rank := strconv.FormatUint(vectorRank(t), 10)
	for _, st := range []string{
		PrekeyTag + "\n" + b.Address().String() + "\n" + rank + "\n1\n" + unknown + "\n2026-11-12T00:00:00Z\n",
		PrekeyTag + "\n" + a.Address().String() + "\n" + rank + "\n1\n" + unknown + "\n2026-11-12T00:00:00z\n",
		PrekeyTag + "\n" + a.Address().String() + "\n" + rank + "\n01\n" + unknown + "\n2026-11-12T00:00:00Z\n",
		PrekeyTag + "\n" + a.Address().String() + "\n0\n1\n" + unknown + "\n2026-11-12T00:00:00Z\n",
	} {
		if _, _, err := VerifyPrekey(a, []byte(st), vectorSign(t, w, []byte(st)), cst, csig, now); err == nil || errors.Is(err, ErrPrekeyType) {
			t.Errorf("%q: %v, want a statement that does not verify", st, err)
		}
	}
}

// bech32Of is hrp and data, in Bech32's alphabet, with the checksum that makes
// them a Bech32 string: a test's way to write one whose data breaks a rule.
func bech32Of(hrp, data string) string {
	var values []byte
	for i := range len(hrp) {
		values = append(values, hrp[i]>>5)
	}
	values = append(values, 0)
	for i := range len(hrp) {
		values = append(values, hrp[i]&31)
	}
	for i := range len(data) {
		values = append(values, byte(strings.IndexByte(bech32Charset, data[i])))
	}
	chk := bech32Polymod(append(values, 0, 0, 0, 0, 0, 0)) ^ 1
	out := hrp + "1" + data
	for i := range 6 {
		out += string(bech32Charset[chk>>(25-5*i)&31])
	}
	return out
}

// TestVectorSignatures checks Go's signatures are byte-identical to the
// ssh-keygen ones in the vectors: Ed25519 is deterministic, and a signature
// under a kept certificate carries that certificate's bytes. A signs under its
// certificate, B by its identity, and each identity signs its own
// revocations.
// A revocation of the address, the identity's own signature over fixed text,
// is made by Go as generate.sh made it.
func TestVectorSignatures(t *testing.T) {
	a := vectorIdentity(t, "a")
	if !bytes.Equal(RevocationStatement(a.Address()), read(t, "a/revoke.txt")) {
		t.Error("RevocationStatement differs from a/revoke.txt")
	}
	if !bytes.Equal(vectorSign(t, vectorKey(t, "a"), read(t, "a/revoke.txt")), read(t, "a/revoke.sig")) {
		t.Error("a/revoke.sig is not A's identity's deterministic signature")
	}
	for _, f := range []string{"a/revoke.sig", "a/prekey-1.txt.sig", "a/pass.sig", "message/a-to-b.sig", "b/pass.sig"} {
		if n := len(read(t, f)); n != SignatureSize {
			t.Errorf("%s: %d bytes, want %d", f, n, SignatureSize)
		}
	}
}

func TestVectorPass(t *testing.T) {
	now := vectorNow(t)
	a, b := vectorIdentity(t, "a"), vectorIdentity(t, "b")
	const server = "dromas.example"
	ast, asig := vectorCert(t, "a/work")
	acert, err := CheckCertificate(a, ast, asig, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		id, other *Identity
		mailbox   string
		key       *mldsa.PrivateKey
		cert      *Certificate
		rank      uint64
	}{{a, b, "a", vectorKey(t, "a-work"), acert, vectorRank(t)}, {b, a, "b", vectorKey(t, "b"), nil, 0}} {
		header := strings.TrimSuffix(string(read(t, v.mailbox+"/pass.authorization")), "\n")
		statement := PassStatement(v.id.Address(), v.rank, server, now.Add(PassLifetime))
		if !bytes.Equal(statement, read(t, v.mailbox+"/pass.txt")) {
			t.Errorf("PassStatement differs from %s/pass.txt", v.mailbox)
		}
		if !bytes.Equal(vectorSign(t, v.key, statement), read(t, v.mailbox+"/pass.sig")) {
			t.Errorf("%s/pass.sig is not its signer's deterministic signature", v.mailbox)
		}
		p, err := ParsePass(header)
		if err != nil {
			t.Fatal(err)
		}
		if p.Authorization() != header || p.Rank != v.rank || !bytes.Equal(p.signature, read(t, v.mailbox+"/pass.sig")) {
			t.Errorf("%s/pass.authorization is not the pass a sender writes: %s", v.mailbox, p.Authorization())
		}
		// A pass Go signs, hedged, is another pass of the same statement, and
		// verifies as this one does.
		mine, notAfter, err := NewPass(v.key, v.id.Address(), v.rank, server, now)
		if err != nil || mine == header || !notAfter.Equal(now.Add(PassLifetime)) {
			t.Errorf("NewPass: %v", err)
		}
		if signer, err := p.Verify(v.id, v.cert, server, now); err != nil || signer.Rank() != v.rank || Admits(vectorHeld(t, v.id), signer) != nil {
			t.Errorf("%s/pass.authorization: %v", v.mailbox, err)
		}
		if _, err := p.Verify(v.id, v.cert, "another.example", now); !errors.Is(err, ErrPass) {
			t.Errorf("%s: a pass for one server was taken by another: %v", v.mailbox, err)
		}
		if _, err := p.Verify(v.other, v.cert, server, now); !errors.Is(err, ErrPass) {
			t.Errorf("%s's pass was taken as another mailbox's: %v", v.mailbox, err)
		}
		if _, err := p.Verify(v.id, v.cert, server, now.Add(PassLifetime)); !errors.Is(err, ErrPassExpired) {
			t.Errorf("%s: a pass was taken at the moment it runs out: %v", v.mailbox, err)
		}
	}
	// A's pass names its certificate's serial: with none, or another, it is a
	// pass by a certificate the server does not take a pass by.
	p, err := ParsePass(strings.TrimSuffix(string(read(t, "a/pass.authorization")), "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Verify(a, nil, server, now); !errors.Is(err, ErrCertificate) {
		t.Errorf("A's pass with no certificate: %v", err)
	}
	ost, osig := vectorCert(t, "prekey/outlives-its-certificate")
	other, err := CheckCertificate(a, ost, osig, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Verify(a, other, server, now); !errors.Is(err, ErrCertificate) {
		t.Errorf("A's pass under another certificate: %v", err)
	}
}

// Every pass/ vector is read as its name says (PROTOCOL.md §8): ok-* as
// the same four values as a/pass.authorization, written back as that pass,
// so it verifies as that pass does, and bad-* as no pass. A sender writes
// one of them.
func TestVectorPassForms(t *testing.T) {
	files := glob(t, "pass/*.authorization")
	if len(files) != 42 {
		t.Fatalf("%d pass/ vectors, want 42", len(files))
	}
	now, a := vectorNow(t), vectorIdentity(t, "a")
	st, sig := vectorCert(t, "a/work")
	cert, err := CheckCertificate(a, st, sig, now)
	if err != nil {
		t.Fatal(err)
	}
	header := strings.TrimSuffix(string(read(t, "a/pass.authorization")), "\n")
	want, err := ParsePass(header)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".authorization")
		v := string(read(t, "pass/"+filepath.Base(f)))
		if (v == header) != (name == "ok-as-a-sender-writes-it") {
			t.Errorf("%s: written as a sender writes a pass: %v", name, v == header)
		}
		p, err := ParsePass(v)
		switch {
		case strings.HasPrefix(name, "bad-"):
			if !errors.Is(err, ErrPass) {
				t.Errorf("%s: %v, want ErrPass", name, err)
			}
		case err != nil:
			t.Errorf("%s: refused: %v", name, err)
		case p.Address != want.Address || p.Rank != want.Rank || !p.NotAfter.Equal(want.NotAfter) || !bytes.Equal(p.signature, want.signature):
			t.Errorf("%s: read as other values than a/pass.authorization", name)
		case p.Authorization() != header:
			t.Errorf("%s: written back as %q", name, p.Authorization())
		default:
			if _, err := p.Verify(a, cert, "dromas.example", now); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
	if n := len(read(t, "pass/ok-as-long-as-a-pass-can-be.authorization")); n != MaxPassAuthorization {
		t.Errorf("pass/ok-as-long-as-a-pass-can-be is %d bytes, and MaxPassAuthorization is %d", n, MaxPassAuthorization)
	}
}

// refusedCertificateRevoked is a reader's code at check 7 for a certificate
// the sender's revocation of its certificates covers (PROTOCOL.md §12.3): the
// client's own, beside this package's codes.
const refusedCertificateRevoked = "certificate_revoked"

// plainVerdicts is what B makes of each plain/ vector at ./now, checks 1 to 6
// and then check 7, with A's revocation of certificates held: "" for a
// message that is delivered, or the code it is refused with.
var plainVerdicts = map[string]string{
	"accept-no-padding":                                                          "",
	"accept-padded":                                                              "",
	"accept-anything-after-the-signature":                                        "",
	"accept-every-field":                                                         "",
	"accept-body-more-precise-than-binary64":                                     "",
	"accept-signed-by-the-identity":                                              "",
	"accept-b-to-itself-under-its-certificate":                                   "",
	"refuse-certificate-revoked":                                                 refusedCertificateRevoked,
	"refuse-certificate-ended":                                                   RefusedInvalidSignature,
	"refuse-certificate-of-the-identity-key":                                     RefusedInvalidSignature,
	"refuse-working-key-of-another-type":                                         RefusedKeyType,
	"refuse-certificate-without-its-signature":                                   RefusedInvalidSignature,
	"refuse-certificate-signature-without-its-certificate":                       RefusedInvalidSignature,
	"refuse-signed-by-a-working-key-with-no-certificate":                         RefusedInvalidSignature,
	"refuse-line-changed-after-signing":                                          RefusedInvalidSignature,
	"refuse-signature-flipped":                                                   RefusedInvalidSignature,
	"refuse-another-mailbox-s-certificate":                                       RefusedInvalidSignature,
	"refuse-from-is-not-the-identity":                                            RefusedSenderMismatch,
	"refuse-from-is-not-the-identity-beside-a-certificate-without-its-signature": RefusedSenderMismatch,
	"refuse-identity-truncated-beside-a-certificate-without-its-signature":       RefusedInvalidIdentity,
	"refuse-from-null":                                                           RefusedSenderMismatch,
	"refuse-unsupported-key-type":                                                RefusedKeyType,
	"refuse-from-is-not-the-identity-of-an-unknown-type":                         RefusedSenderMismatch,
	"refuse-to-another-mailbox":                                                  RefusedRecipientMismatch,
	"refuse-no-identity":                                                         RefusedInvalidIdentity,
	"refuse-identity-not-base64":                                                 RefusedInvalidIdentity,
	"refuse-identity-ending-in-a-line-feed":                                      RefusedInvalidIdentity,
	"refuse-identity-ending-in-a-nul":                                            RefusedInvalidIdentity,
	"refuse-identity-truncated":                                                  RefusedInvalidIdentity,
	"refuse-identity-with-null-parameters":                                       RefusedInvalidIdentity,
	"refuse-no-line-feed":                                                        RefusedMalformedMessage,
	"refuse-no-signature":                                                        RefusedMalformedMessage,
	"refuse-signature-a-byte-short":                                              RefusedMalformedMessage,
	"refuse-blank-line-before-the-signature":                                     RefusedInvalidSignature,
	"refuse-signature-first":                                                     RefusedInvalidEnvelope,
	"refuse-envelope-on-two-lines":                                               RefusedInvalidEnvelope,
}

// verdictOf is what B makes of plaintext pt at now: OpenSigned's checks, then
// check 7, the sender's held revocation of its certificates applied to its
// signer (PROTOCOL.md §12.3): a certificate it covers is certificate_revoked.
func verdictOf(t *testing.T, pt []byte, b *Identity, now time.Time) (*Signed, string) {
	t.Helper()
	m, err := OpenSigned(pt, b.Address(), now)
	if err != nil {
		var refused *EnvelopeError
		if !errors.As(err, &refused) {
			t.Fatalf("refused as %v, with no code", err)
		}
		return nil, refused.Code
	}
	switch err := Admits(vectorHeld(t, m.Sender), m.Signer); {
	case errors.Is(err, ErrRevokedSigner):
		return m, refusedCertificateRevoked
	case err != nil:
		t.Fatal(err)
	}
	return m, ""
}

func TestVectorPlaintexts(t *testing.T) {
	now := vectorNow(t)
	a, b := vectorIdentity(t, "a"), vectorIdentity(t, "b")
	seen := 0
	for _, f := range glob(t, "plain/*.txt") {
		name := strings.TrimSuffix(filepath.Base(f), ".txt")
		from, rank := a, vectorRank(t)
		switch {
		case strings.Contains(name, "b-to-itself"):
			from = b
		case strings.Contains(name, "signed-by-the-identity"):
			rank = 0
		}
		want, known := plainVerdicts[name]
		if !known {
			t.Errorf("%s: unknown vector", name)
			continue
		}
		seen++
		pt, _ := os.ReadFile(f)
		m, got := verdictOf(t, pt, b, now)
		switch {
		case got != want:
			t.Errorf("%s: %q, want %q", name, got, want)
		case want == "" && (m.Sender.Address() != from.Address() || m.Envelope.From != from.Address() || m.Signer.Rank() != rank):
			t.Errorf("%s: delivered as from %s, signed by rank %d", name, m.Sender.Address(), m.Signer.Rank())
		}
		// The line that was checked is the first line as it arrived, byte
		// for byte: nothing is verified or read from a rebuilt copy.
		if m != nil && !bytes.HasPrefix(pt, m.Line) {
			t.Errorf("%s: the line that was verified is not the bytes that arrived", name)
		}
	}
	if seen != len(plainVerdicts) {
		t.Errorf("%d of %d plain/ vectors are present", seen, len(plainVerdicts))
	}
	// What follows the signature is never read: after the signature in this
	// vector comes the line again and B's signature over it, and the message
	// is still A's.
	if m, err := OpenSigned(read(t, "plain/accept-anything-after-the-signature.txt"), b.Address(), now); err != nil || !bytes.Equal(m.Signature, read(t, "message/a-to-b.sig")) {
		t.Errorf("the signature taken is not the bytes after the line: %v", err)
	}
	// Check 7 is the revocation of certificates alone. The refusal there
	// passes checks 1 to 6 and is taken where no revocation is held; and a
	// certificate it takes, A's, is refused by a revocation that covers it.
	for name, held := range map[string]*RevokedCertificates{
		"refuse-certificate-revoked": nil,
		"accept-padded":              {Address: a.Address(), Through: vectorRank(t)},
	} {
		m, err := OpenSigned(read(t, "plain/"+name+".txt"), b.Address(), now)
		if err != nil {
			t.Errorf("%s: control: refused before check 7: %v", name, err)
			continue
		}
		if err := Admits(held, m.Signer); (held == nil) != (err == nil) {
			t.Errorf("%s: control: with %v held: %v", name, held, err)
		}
	}
}

// The message/ vector is what a client makes from the same keys, sealed to
// its recipient's prekey: A's, under its certificate, to B; and it is
// delivered to B, with what B holds of A.
func TestVectorMessage(t *testing.T) {
	now := vectorNow(t)
	a, b := vectorIdentity(t, "a"), vectorIdentity(t, "b")
	cst, csig := vectorCert(t, "a/work")
	// Go builds the same plaintext as the stock tools did: the line, with
	// the certificate it is signed under, the signature by A's working key,
	// and the padding for B's prekey.
	env := &Envelope{From: a.Address(), To: b.Address(), SentAt: now, MsgID: "6f1d2c3b-4a5e-4f60-8a7b-9c0d1e2f3a4b", Identity: a.Document(), Body: []byte(`"hello"`), Certificate: cst, CertificateSignature: csig}
	line, err := env.Line()
	if err != nil {
		t.Fatal(err)
	}
	sig := vectorSign(t, vectorKey(t, "a-work"), line)
	if !bytes.Equal(line, read(t, "message/a-to-b.line")) || !bytes.Equal(sig, read(t, "message/a-to-b.sig")) {
		t.Errorf("the line or its signature differs from message/a-to-b's:\n%s", line)
	}
	pt, sealed := Plaintext(line, sig, PostQuantum)
	m := read(t, "message/a-to-b.age")
	if !bytes.Equal(pt, read(t, "message/a-to-b.plain")) || sealed != len(m) {
		t.Errorf("Plaintext differs from message/a-to-b.plain: %d bytes for a file of %d, want %d", len(pt), sealed, len(m))
	}
	if !bytes.HasPrefix(m, []byte("age-encryption.org/v1\n-> mlkem768x25519 ")) {
		t.Error("the message is not an age file to one mlkem768x25519 recipient")
	}
	if len(m) != PaddedSize(len(m)) {
		t.Errorf("the message is %d bytes, not a whole number of blocks", len(m))
	}
	// B takes it, with what it holds of A.
	if opened, err := OpenSigned(pt, b.Address(), now); err != nil || opened.Sender.Address() != a.Address() || Admits(vectorHeld(t, a), opened.Signer) != nil {
		t.Errorf("not delivered to B: %v", err)
	}
	// And it decrypts, with the published test identity of B's prekey (C2SP's
	// age testkit), to exactly that plaintext.
	ids, err := age.ParseIdentities(bytes.NewReader(read(t, "input/b-1.pq.key")))
	if err != nil {
		t.Fatal(err)
	}
	r, err := age.Decrypt(bytes.NewReader(m), ids...)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, pt) {
		t.Errorf("decrypts to other bytes than its .plain (%v)", err)
	}
}

// The ciphertext is the file typage, a second age implementation, read:
// testdata/vectors/README.md names it by its SHA-256, and a file made again
// fails this until typage reads it and the README names it (#454 item 3).
func TestTheCiphertextsAreTheOnesTypageRead(t *testing.T) {
	t.Parallel()
	readme := string(read(t, "README.md"))
	named := regexp.MustCompile("`message/([ab]-to-[bc])\\.age` \\(sha256 `([0-9a-f]{64})`\\)").FindAllStringSubmatch(readme, -1)
	if files := glob(t, "message/*.age"); len(named) != len(files) || len(files) != 1 {
		t.Fatalf("the README names %d ciphertexts by their hash, and there are %d: want the one", len(named), len(files))
	}
	for _, m := range named {
		sum := sha256.Sum256(read(t, "message/"+m[1]+".age"))
		if got := hex.EncodeToString(sum[:]); got != m[2] {
			t.Errorf("message/%s.age is sha256 %s, and the README names %s as what typage read", m[1], got, m[2])
		}
	}
}

func TestVectorEnvelopes(t *testing.T) {
	now := vectorNow(t)
	a, b := vectorIdentity(t, "a"), vectorIdentity(t, "b")
	for _, f := range glob(t, "envelope/*.json") {
		name := strings.TrimSuffix(filepath.Base(f), ".json")
		pt, _ := os.ReadFile(f)
		env, err := OpenEnvelope(pt, a.Address(), b.Address(), now)
		switch {
		case strings.HasPrefix(name, "accept-"):
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			if name == "accept-case-variant-key" && err == nil && string(env.Body) != `"benign"` {
				t.Errorf("%s: body %s: BODY is an unknown key, never the body", name, env.Body)
			}
			// The group read: the three, sorted, each once, or none (PROTOCOL.md §9.1).
			var want []Address
			if name == "accept-group" || name == "accept-group-unsorted-with-a-duplicate" {
				want = sortedGroup([]Address{a.Address(), b.Address(), vectorThird(t)})
			}
			if err == nil && !slices.Equal(env.Group, want) {
				t.Errorf("%s: group %v, want %v", name, env.Group, want)
			}
		case strings.HasPrefix(name, "refuse-"):
			// Every refusal has its code: invalid_envelope, but for these.
			want := map[string]string{
				"refuse-7-days-and-1s-old":   RefusedMessageExpired,
				"refuse-1-hour-and-1s-ahead": RefusedMessageNotYetValid,
				"refuse-from-not-signer":     RefusedSenderMismatch,
				"refuse-from-null":           RefusedSenderMismatch, // null is a member left out
				"refuse-to-another-mailbox":  RefusedRecipientMismatch,
				"refuse-no-to":               RefusedRecipientMismatch, // a to left out names no recipient
				"refuse-to-null":             RefusedRecipientMismatch, // null is a member left out
			}[name]
			if want == "" {
				want = RefusedInvalidEnvelope // an uppercase from or to is no address at all
			}
			var ee *EnvelopeError
			if !errors.As(err, &ee) || ee.Code != want {
				t.Errorf("%s: refused as %v, want the code %s", name, err, want)
			}
		default:
			t.Errorf("%s: unknown vector", name)
		}
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
