package protocol

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

// certMailbox is an identity, its private key, and a working key.
type certMailbox struct {
	id       *Identity
	identity *mldsa.PrivateKey
	work     *mldsa.PrivateKey
}

// newKey is a new ML-DSA-87 key.
func newKey(t testing.TB) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newCertMailbox(t testing.TB) certMailbox {
	t.Helper()
	identity := newKey(t)
	id, err := NewIdentity(identity.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return certMailbox{id: id, identity: identity, work: newKey(t)}
}

// testLifetime is how long a test's certificates run: the reference server's
// default maximum, 45 days and the hour, which a client asks for, and
// MaxCertificateLifetime, the most any verifier takes.
const testLifetime = 45*24*time.Hour + MaxSkew

// certify is b's certificate of its working key, of serial n, made at now.
func (b certMailbox) certify(t testing.TB, n uint64, now time.Time) *Certificate {
	t.Helper()
	c, err := NewCertificate(b.id, b.identity, b.work.PublicKey(), n, now, testLifetime)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// spkiB64 is a key's SubjectPublicKeyInfo in base64, as a certificate's line
// 6 holds it.
func spkiB64(t testing.TB, pub any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// rawStatement is a certificate statement's six lines, for a test to change
// before it joins and signs them.
func (b certMailbox) rawStatement(t testing.TB, now time.Time) []string {
	t.Helper()
	after := now.UTC().Truncate(time.Second).Add(-time.Minute)
	return []string{CertificateTag, b.id.Address().String(), "7", after.Format(TimeLayout), after.Add(testLifetime).Format(TimeLayout), spkiB64(t, b.work.PublicKey())}
}

// joined is lines as a statement: each ending in LF.
func joined(lines []string) []byte { return []byte(strings.Join(lines, "\n") + "\n") }

// signed is the identity's signature over statement.
func (b certMailbox) signed(t testing.TB, statement []byte) []byte {
	t.Helper()
	sig, err := Sign(b.identity, statement)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestCertificateRoundTrip(t *testing.T) {
	t.Parallel()
	b := newCertMailbox(t)
	now := time.Date(2026, 10, 10, 12, 0, 0, 0, time.UTC)
	c := b.certify(t, 7, now)
	if c.Serial() != 7 || !c.NotBefore().Equal(now.Add(-MaxSkew)) || c.Lifetime() != testLifetime || !c.WorkingKey().Equal(b.work.PublicKey()) {
		t.Fatalf("made %d %v %v", c.Serial(), c.NotBefore(), c.Lifetime())
	}
	// The statement is the six lines of PROTOCOL.md §7, as §12.7's printf writes them.
	want := joined([]string{CertificateTag, b.id.Address().String(), "7", now.Add(-MaxSkew).Format(TimeLayout), now.Add(-MaxSkew + testLifetime).Format(TimeLayout), spkiB64(t, b.work.PublicKey())})
	if !bytes.Equal(c.Statement(), want) {
		t.Errorf("the statement:\n%s\nwant\n%s", c.Statement(), want)
	}
	again, err := CheckCertificate(b.id, c.Statement(), c.Signature(), now)
	if err != nil || !again.Same(c) {
		t.Fatalf("read back: %v", err)
	}
	// Signed again, it is the same certificate: two signatures of one statement.
	if d, err := CheckCertificate(b.id, c.Statement(), b.signed(t, c.Statement()), now); err != nil || !d.Same(c) || bytes.Equal(d.Signature(), c.Signature()) {
		t.Errorf("signed again: %v", err)
	}
	for at, want := range map[time.Time]error{
		now.Add(-MaxSkew):                              nil,
		now.Add(-MaxSkew - time.Second):                ErrCertificateNotBegun,
		now.Add(-MaxSkew + testLifetime - time.Second): nil,
		now.Add(-MaxSkew + testLifetime):               ErrCertificateEnded,
	} {
		if _, err := CheckCertificate(b.id, c.Statement(), c.Signature(), at); !errors.Is(err, want) || (want == nil) != (err == nil) {
			t.Errorf("at %v: %v, want %v", at, err, want)
		}
	}
	// No certificate of the identity key itself: its signature would read as
	// a working key's, at a rank above a revocation.
	if _, err := NewCertificate(b.id, b.identity, b.identity.PublicKey(), 7, now, testLifetime); !errors.Is(err, ErrCertificate) {
		t.Errorf("a certificate of the identity key: %v", err)
	}
	// Nor one the identity key does not sign.
	if _, err := NewCertificate(b.id, b.work, b.work.PublicKey(), 7, now, testLifetime); err == nil {
		t.Error("a certificate by another key than the identity's was made")
	}
}

// Every rule of PROTOCOL.md §7 refuses a certificate that breaks it, as
// ErrCertificate, before its dates are read; a working key of another type
// is ErrIdentityType, as an identity of one is.
func TestCertificateRules(t *testing.T) {
	t.Parallel()
	b, other := newCertMailbox(t), newCertMailbox(t)
	now := time.Date(2026, 10, 10, 12, 0, 0, 0, time.UTC)
	k44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	good := b.rawStatement(t, now)
	set := func(i int, v string) func([]string) []string {
		return func(l []string) []string { l[i] = v; return l }
	}
	for _, tc := range []struct {
		name string
		edit func([]string) []string
		sig  func([]byte) []byte
		want error
	}{
		{"another tag", set(0, "dromas-cert-v2"), nil, ErrCertificate},
		{"another mailbox", set(1, other.id.Address().String()), nil, ErrCertificate},
		{"no address", set(1, "x"), nil, ErrCertificate},
		{"serial 0", set(2, "0"), nil, ErrCertificate},
		{"a serial past 2^53 − 1", set(2, "9007199254740992"), nil, ErrCertificate},
		{"a serial with a leading zero", set(2, "07"), nil, ErrCertificate},
		{"valid after not a time", set(3, "2026-10-10T12:00:00+00:00"), nil, ErrCertificate},
		{"valid before not a time", set(4, "2026-10-10 12:00:00Z"), nil, ErrCertificate},
		{"a second longer than the protocol's maximum", func(l []string) []string {
			after, _ := ParseTime(l[3])
			l[4] = after.Add(MaxCertificateLifetime + time.Second).Format(TimeLayout)
			return l
		}, nil, ErrCertificate},
		{"the identity key certified", set(5, spkiB64(t, b.identity.PublicKey())), nil, ErrCertificate},
		{"a working key not in base64's one encoding", set(5, spkiB64(t, b.work.PublicKey())+"\n"), nil, ErrCertificate},
		{"a working key of another type", set(5, spkiB64(t, k44.PublicKey())), nil, ErrIdentityType},
		{"no working key", set(5, base64.StdEncoding.EncodeToString([]byte("x"))), nil, ErrCertificate},
		{"a seventh line", func(l []string) []string { return append(l, "x") }, nil, ErrCertificate},
		{"a CR", set(2, "7\r"), nil, ErrCertificate},
		{"signed by another identity", nil, func(st []byte) []byte { return other.signed(t, st) }, ErrCertificate},
		{"a signature a byte short", nil, func(st []byte) []byte { return b.signed(t, st)[1:] }, ErrCertificate},
		{"a signature with a bit flipped", nil, func(st []byte) []byte { s := b.signed(t, st); s[100] ^= 1; return s }, ErrCertificate},
		{"no signature", nil, func([]byte) []byte { return nil }, ErrCertificate},
	} {
		lines := append([]string(nil), good...)
		if tc.edit != nil {
			lines = tc.edit(lines)
		}
		st := joined(lines)
		sig := b.signed(t, st)
		if tc.sig != nil {
			sig = tc.sig(st)
		}
		for i, check := range []func() error{
			func() error { _, err := CheckCertificate(b.id, st, sig, now); return err },
			func() error { _, err := CheckCertificateRecord(b.id, st, sig); return err },
		} {
			err := check()
			if i == 1 && strings.Contains(tc.name, "maximum") {
				if err != nil { // a record is judged by every rule but its dates
					t.Errorf("%s: a record refused: %v", tc.name, err)
				}
				continue
			}
			if !errors.Is(err, tc.want) || errors.Is(err, ErrCertificateTime) {
				t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
			}
		}
	}
	if _, err := CheckCertificate(b.id, joined(good), b.signed(t, joined(good)), now); err != nil {
		t.Fatalf("the statement every case changes: %v", err)
	}
	// Without its last LF, or with a byte after it.
	st := joined(good)
	for name, bad := range map[string][]byte{"no last LF": st[:len(st)-1], "a byte after": append(bytes.Clone(st), 'x')} {
		if _, err := CheckCertificate(b.id, bad, b.signed(t, bad), now); !errors.Is(err, ErrCertificate) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSerialAt(t *testing.T) {
	for _, c := range []struct {
		name  string
		now   int64
		above uint64
		want  uint64
	}{
		{"a new mailbox: the clock", 1_800_000_000, 0, 1_800_000_000},
		{"the clock has moved on: the clock", 1_800_000_000, 1_700_000_000, 1_800_000_000},
		{"a mailbox numbered by a count before: the clock", 1_800_000_000, 7, 1_800_000_000},
		{"one below the clock: the clock", 1_800_000_000, 1_799_999_999, 1_800_000_000},
		{"the same second: one above", 1_800_000_000, 1_800_000_000, 1_800_000_001},
		{"the clock reads behind the last: one above", 1_800_000_000, 1_900_000_000, 1_900_000_001},
		{"a clock at 1970: never 0", 0, 0, 1},
		{"a clock before 1970: never 0", -5, 0, 1},
		{"a clock before 1970, and a serial known", -5, 41, 42},
	} {
		if got := SerialAt(time.Unix(c.now, 0), c.above); got != c.want {
			t.Errorf("%s: SerialAt(%d, %d) = %d, want %d", c.name, c.now, c.above, got, c.want)
		}
	}
}

// A mailbox's own record is judged by every rule of a certificate but its dates
// (CheckCertificateRecord; PROTOCOL.md §12.4): what CheckCertificate refuses
// at now for a date, it takes; what it refuses for anything else, it refuses.
func TestARecordIsJudgedByEveryRuleButItsDates(t *testing.T) {
	t.Parallel()
	b, other := newCertMailbox(t), newCertMailbox(t)
	now := time.Date(2026, 10, 25, 1, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		after  time.Time
		before time.Time
		by     certMailbox
		record bool // whether a record is taken
	}{
		{name: "ended long ago", after: time.Unix(1, 0), before: time.Unix(2, 0), record: true},
		{name: "not begun", after: now.Add(time.Minute), before: now.Add(time.Hour), record: true},
		{name: "not begun, ending at the last date", after: LastDate.Add(-time.Hour), before: LastDate, record: true},
		{name: "ends before it begins", after: now, before: now.Add(-time.Second), record: true},
		{name: "longer than the protocol's maximum", after: now.Add(-time.Hour), before: now.Add(MaxCertificateLifetime), record: true},
		{name: "signed by another key", after: now.Add(-time.Hour), before: now.Add(time.Hour), by: other},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := CertificateStatement(b.id.Address(), 7, tc.after, tc.before, b.work.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			by := tc.by
			if by.id == nil {
				by = b
			}
			sig := by.signed(t, st)
			_, atNow := CheckCertificate(b.id, st, sig, now)
			_, atStart := CheckCertificate(b.id, st, sig, tc.after)
			if atNow == nil && atStart == nil {
				t.Fatal("taken at now and at its start: this case is no test of the record")
			}
			_, err = CheckCertificateRecord(b.id, st, sig)
			if tc.record && err != nil {
				t.Fatalf("a record refused: %v", err)
			}
			if !tc.record && !errors.Is(err, ErrCertificate) {
				t.Fatalf("a record taken that breaks a rule that is no date: %v", err)
			}
		})
	}
}

// The working key on a certificate's line 6 is read before the certificate
// is checked, by its form alone: an ML-DSA-87 key, ErrIdentityType for a
// SubjectPublicKeyInfo of another algorithm, and ErrCertificate for anything
// else (PROTOCOL.md §12.3 check 4).
func TestCertificateKeyIsReadByItsFormAlone(t *testing.T) {
	t.Parallel()
	b := newCertMailbox(t)
	now := time.Now()
	lines := b.rawStatement(t, now)
	if k, err := CertificateKey(joined(lines)); err != nil || !k.Equal(b.work.PublicKey()) {
		t.Fatalf("the working key: %v", err)
	}
	k65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	lines[5] = spkiB64(t, k65.PublicKey())
	if _, err := CertificateKey(joined(lines)); !errors.Is(err, ErrIdentityType) {
		t.Errorf("an ML-DSA-65 key: %v", err)
	}
	lines[5] = "not base64!"
	if _, err := CertificateKey(joined(lines)); !errors.Is(err, ErrCertificate) {
		t.Errorf("not base64: %v", err)
	}
	if _, err := CertificateKey([]byte("dromas-cert-v1\n")); !errors.Is(err, ErrCertificate) {
		t.Errorf("one line: %v", err)
	}
}

// testPrekeyRecipient is a new post-quantum age recipient, a prekey's key.
func testPrekeyRecipient(t testing.TB) string {
	t.Helper()
	k, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return k.Recipient().String()
}
