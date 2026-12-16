package protocol

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"
)

// VerifySigned takes a signature by the identity where no certificate comes
// with it, and one by the working key of the certificate that does, and
// refuses each other pairing: a certificate without its signature, the
// identity's signature under a certificate, the working key's with none, and
// a signature of another length before anything is verified (PROTOCOL.md
// §5.4).
func TestVerifySignedFindsTheSignerByWhatComesWithIt(t *testing.T) {
	t.Parallel()
	b := newCertMailbox(t)
	now := time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC)
	c := b.certify(t, 9, now)
	msg := []byte("{}\n")
	byID, err := Sign(b.identity, msg)
	if err != nil {
		t.Fatal(err)
	}
	byWork, err := Sign(b.work, msg)
	if err != nil {
		t.Fatal(err)
	}
	if s, err := VerifySigned(b.id, msg, byID, nil, nil, now); err != nil || !s.Identity() || s.Rank() != 0 {
		t.Errorf("the identity's: %v", err)
	}
	if s, err := VerifySigned(b.id, msg, byWork, c.Statement(), c.Signature(), now); err != nil || s.Identity() || s.Rank() != 9 {
		t.Errorf("the working key's under its certificate: %v", err)
	}
	for name, try := range map[string]func() error{
		"the working key's, with no certificate": func() error { _, err := VerifySigned(b.id, msg, byWork, nil, nil, now); return err },
		"the identity's, under a certificate":    func() error { _, err := VerifySigned(b.id, msg, byID, c.Statement(), c.Signature(), now); return err },
		"a certificate without its signature":    func() error { _, err := VerifySigned(b.id, msg, byWork, c.Statement(), nil, now); return err },
		"a certificate's signature without it":   func() error { _, err := VerifySigned(b.id, msg, byWork, nil, c.Signature(), now); return err },
		"a signature a byte longer":              func() error { _, err := VerifySigned(b.id, msg, append(byID, 0), nil, nil, now); return err },
		"another message":                        func() error { _, err := VerifySigned(b.id, []byte("[]\n"), byID, nil, nil, now); return err },
		"under a certificate that has ended": func() error {
			_, err := VerifySigned(b.id, msg, byWork, c.Statement(), c.Signature(), c.NotAfter())
			return err
		},
		"under another identity's certificate": func() error {
			o := newCertMailbox(t)
			_, err := VerifySigned(o.id, msg, byWork, c.Statement(), c.Signature(), now)
			return err
		},
	} {
		if err := try(); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if _, err := VerifySigned(b.id, msg, byID[1:], c.Statement(), []byte("x"), now); !errors.Is(err, ErrSignatureSize) {
		t.Errorf("a short signature under a certificate that does not verify: %v, want the length refused first", err)
	}
}

func TestAdmitsTakesTheIdentityAndACertificateAboveTheRevocation(t *testing.T) {
	t.Parallel()
	b := newCertMailbox(t)
	now := time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC)
	under := func(serial uint64) *Signer {
		t.Helper()
		c, err := NewCertificate(b.id, b.identity, b.work.PublicKey(), serial, now, testLifetime)
		if err != nil {
			t.Fatal(err)
		}
		return &Signer{cert: c}
	}
	through := func(n uint64) *RevokedCertificates {
		t.Helper()
		r, err := NewRevokedCertificates(b.id.Address(), n)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, c := range []struct {
		name   string
		held   *RevokedCertificates
		signer *Signer
		want   error
	}{
		{"the identity, none held", nil, IdentitySigner(), nil},
		{"the identity, a revocation through 1 held", through(1), IdentitySigner(), nil},
		{"the identity, a revocation through the highest serial held", through(MaxSerial), IdentitySigner(), nil},
		{"a certificate, none held", nil, under(1), nil},
		{"the highest certificate, none held", nil, under(MaxSerial), nil},
		{"a certificate below N", through(5), under(4), ErrRevokedSigner},
		{"a certificate at N", through(5), under(5), ErrRevokedSigner},
		{"a certificate above N", through(5), under(6), nil},
		{"the highest certificate, through the highest serial", through(MaxSerial), under(MaxSerial), ErrRevokedSigner},
	} {
		if err := Admits(c.held, c.signer); !errors.Is(err, c.want) || (c.want == nil && err != nil) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

// A prekey statement's order is its rank line, then its serial, and the
// certificate beside it tells two certificates of one serial apart; nothing
// is verified (PROTOCOL.md §5.3).
func TestPrekeyOrderIsTheSignersRankThenTheSerial(t *testing.T) {
	t.Parallel()
	st := func(rank, serial uint64) []byte {
		return []byte(fmt.Sprintf("%s\nx\n%d\n%d\nage1pq1x\n2026-12-01T00:00:00Z\n", PrekeyTag, rank, serial))
	}
	if o, err := PrekeyOrder(st(0, 7), nil); err != nil || o != (Order{Serial: 7}) {
		t.Errorf("the identity's: %+v, %v", o, err)
	}
	cert := []byte("a certificate's statement")
	if o, err := PrekeyOrder(st(1_800_000_000, 7), cert); err != nil || o != (Order{Rank: 1_800_000_000, Serial: 7, Signer: sha256.Sum256(cert)}) {
		t.Errorf("a certificate's: %+v, %v", o, err)
	}
	for _, bad := range [][]byte{[]byte("dromas-prekey-v1\nx\n01\n7\n"), []byte("dromas-prekey-v1\nx\n0\n0\n"), []byte("x")} {
		if _, err := PrekeyOrder(bad, nil); err == nil {
			t.Errorf("%q: ordered", bad)
		}
	}
	for _, c := range []struct {
		o, p Order
		less bool
	}{
		{Order{Rank: 0, Serial: MaxSerial}, Order{Rank: 1, Serial: 1}, true}, // any certificate passes the identity
		{Order{Rank: 3, Serial: 9}, Order{Rank: 4, Serial: 1}, true},         // a later certificate passes any serial
		{Order{Rank: 3, Serial: 2}, Order{Rank: 3, Serial: 3}, true},
		{Order{Rank: 0, Serial: 2}, Order{Rank: 0, Serial: 3}, true},
		{Order{Rank: 3, Serial: 3}, Order{Rank: 3, Serial: 3}, false},
		{Order{Rank: 4, Serial: 1}, Order{Rank: 3, Serial: 9}, false},
		{Order{Rank: 1, Serial: 1}, Order{Rank: 0, Serial: MaxSerial}, false},
	} {
		if got := c.o.Less(c.p); got != c.less {
			t.Errorf("(%d, %d) < (%d, %d): %v", c.o.Rank, c.o.Serial, c.p.Rank, c.p.Serial, got)
		}
	}
}

// A prekey statement names its signer on line 3 (PROTOCOL.md §5.2): rank 0
// with no certificate beside it, and otherwise the certificate whose serial is
// the rank. VerifyPrekey refuses every other pairing, and takes these two.
func TestAPrekeyStatementsRankIsItsSigners(t *testing.T) {
	t.Parallel()
	b := newCertMailbox(t)
	now := time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC)
	c := b.certify(t, 9, now)
	key := testPrekeyRecipient(t)
	st := func(rank uint64) []byte {
		return (&Prekey{Address: b.id.Address(), Rank: rank, Serial: 1, Key: key, NotAfter: now.Add(time.Hour)}).Statement()
	}
	sign := func(k certMailbox, work bool, m []byte) []byte {
		key := k.identity
		if work {
			key = k.work
		}
		sig, err := Sign(key, m)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	if _, s, err := VerifyPrekey(b.id, st(0), sign(b, false, st(0)), nil, nil, now); err != nil || !s.Identity() {
		t.Errorf("rank 0 by the identity: %v", err)
	}
	if _, s, err := VerifyPrekey(b.id, st(9), sign(b, true, st(9)), c.Statement(), c.Signature(), now); err != nil || s.Rank() != 9 {
		t.Errorf("rank 9 under certificate 9: %v", err)
	}
	for name, try := range map[string]func() error{
		"rank 0 with a certificate": func() error {
			_, _, err := VerifyPrekey(b.id, st(0), sign(b, true, st(0)), c.Statement(), c.Signature(), now)
			return err
		},
		"rank 9 with none": func() error {
			_, _, err := VerifyPrekey(b.id, st(9), sign(b, false, st(9)), nil, nil, now)
			return err
		},
		"rank 8 under certificate 9": func() error {
			_, _, err := VerifyPrekey(b.id, st(8), sign(b, true, st(8)), c.Statement(), c.Signature(), now)
			return err
		},
	} {
		if err := try(); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

// A send names its statement by the SHA-256 of the statement's bytes, in
// lowercase hex, the form ParseSendQuery takes.
func TestStatementHashIsTheStatementsSHA256(t *testing.T) {
	t.Parallel()
	st := []byte(PrekeyTag + "\nx\n0\n1\nage1pq1x\n2026-12-01T00:00:00Z\n")
	sum := sha256.Sum256(st)
	if got := StatementHash(st); got != fmt.Sprintf("%x", sum) || !statementGrammar.MatchString(got) {
		t.Errorf("StatementHash: %s", got)
	}
	if q, err := ParseSendQuery(SendQuery{Statement: StatementHash(st)}.Encode()); err != nil || q.Statement != StatementHash(st) {
		t.Errorf("a send's query does not carry the hash: %+v, %v", q, err)
	}
	if StatementHash(st[1:]) == StatementHash(st) {
		t.Error("two statements are named alike")
	}
}

// certificate_lifetime_too_long is under its status, and carries the server's maximum.
func TestCertificateTooLongsCode(t *testing.T) {
	t.Parallel()
	if CodeCertificateLifetimeTooLong.Status() != 400 {
		t.Errorf("certificate_lifetime_too_long %d", CodeCertificateLifetimeTooLong.Status())
	}
	var p Problem
	if err := Unmarshal([]byte(`{"type":"`+CodeCertificateLifetimeTooLong.TypeURI()+`","code":"certificate_lifetime_too_long","status":400,"max_certificate_lifetime_seconds":3891600}`), &p); err != nil || p.CodeAt(400) != CodeCertificateLifetimeTooLong || p.MaxCertificateLifetime == nil || *p.MaxCertificateLifetime != 3891600 {
		t.Errorf("a certificate_lifetime_too_long problem: %+v, %v", p, err)
	}
	if err := Unmarshal([]byte(`{"code":"certificate_lifetime_too_long","status":400,"max_certificate_lifetime_seconds":-1}`), &p); err == nil {
		t.Error("a negative max_certificate_lifetime_seconds was taken")
	}
}
