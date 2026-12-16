package protocol

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// A mailbox's identity may certify a working key, and the working key then
// signs what the mailbox says (PROTOCOL.md §5, §7). A certificate is a
// statement, certificate-statement, and the identity's signature over it. A
// certificate's lifetime is its maker's, up to the maximum its server takes;
// a verifier holds it to its window alone.

// CertificateTag is line 1 of every v1 certificate statement.
const CertificateTag = "dromas-cert-v1"

// LastDate is the latest moment a time can name: 9999-12-31T23:59:59Z, the
// last second of a four-digit year (PROTOCOL.md §2.2).
var LastDate = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

// MaxCertificateLifetime is the longest a certificate may run, valid before
// less valid after: 45 days and MaxSkew, the hour a maker dates one back
// (PROTOCOL.md §7). Every verifier refuses a longer one, so a stolen working
// key signs for at most this long after its certificate began, whatever a
// server serves as its maximum (§15.5). A server's maximum is at most this.
const MaxCertificateLifetime = 45*24*time.Hour + MaxSkew

// Every certificate error wraps one of these. ErrCertificate: it is not a
// certificate of this identity, or it breaks a rule of the format, the limit
// on how long it may run among them. ErrCertificateTime: it has not begun or
// it has ended, by the verifier's own clock. Which of the two it is,
// ErrCertificateNotBegun or ErrCertificateEnded, and each is an
// ErrCertificateTime. A working key of a type this package does not verify
// is ErrIdentityType, as an identity of one is.
var (
	ErrCertificate         = errors.New("bad certificate")
	ErrCertificateTime     = errors.New("the certificate is not valid now")
	ErrCertificateNotBegun = fmt.Errorf("%w: it has not begun", ErrCertificateTime)
	ErrCertificateEnded    = fmt.Errorf("%w: it has ended", ErrCertificateTime)
)

// Certificate is a working key's certificate that has passed CheckCertificate
// or CheckCertificateRecord: its statement and the identity's signature over
// it, as they were given, and the fields of the statement.
type Certificate struct {
	statement, signature []byte
	serial               uint64
	after, before        time.Time
	work                 *mldsa.PublicKey
}

// CertificateStatement is the text an identity signs to certify the working
// key work for the mailbox a, at serial, valid from after until before
// (PROTOCOL.md §7): six lines, each ending in LF, the last the working key's
// SubjectPublicKeyInfo in base64.
func CertificateStatement(a Address, serial uint64, after, before time.Time, work *mldsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(work)
	if err != nil {
		return nil, err
	}
	return []byte(CertificateTag + "\n" + a.String() + "\n" + strconv.FormatUint(serial, 10) + "\n" +
		after.UTC().Format(TimeLayout) + "\n" + before.UTC().Format(TimeLayout) + "\n" +
		base64.StdEncoding.EncodeToString(der) + "\n"), nil
}

// certificateLines splits a certificate statement into its six lines, each
// ending in LF and holding no CR, with nothing after the last, or reports
// false.
func certificateLines(statement []byte) ([]string, bool) {
	if !bytes.HasSuffix(statement, []byte("\n")) || bytes.IndexByte(statement, '\r') >= 0 {
		return nil, false
	}
	lines := strings.Split(string(statement[:len(statement)-1]), "\n")
	return lines, len(lines) == 6 && lines[0] == CertificateTag
}

// CertificateKey reads the working key on line 6 of a certificate statement,
// checking nothing else of it: an ML-DSA-87 key, ErrIdentityType for the
// base64 of a well-formed SubjectPublicKeyInfo of another algorithm, and
// ErrCertificate for anything else. It is how a reader learns the type of the
// key that signed a message before it takes the signature (PROTOCOL.md §9.2,
// §12.3 check 4).
func CertificateKey(statement []byte) (*mldsa.PublicKey, error) {
	lines, ok := certificateLines(statement)
	if !ok {
		return nil, fmt.Errorf("%w: it is not six lines that begin %q", ErrCertificate, CertificateTag)
	}
	der, err := base64.StdEncoding.Strict().DecodeString(lines[5])
	if err != nil || base64.StdEncoding.EncodeToString(der) != lines[5] {
		return nil, fmt.Errorf("%w: line 6 is not base64 in its one encoding", ErrCertificate)
	}
	key, err := parsePublicKey(der)
	switch {
	case errors.Is(err, ErrIdentityType):
		return nil, err
	case err != nil:
		return nil, fmt.Errorf("%w: line 6 is not a working key's SubjectPublicKeyInfo: %v", ErrCertificate, err)
	}
	return key, nil
}

// parseCertificate reads a certificate statement's fields by its form alone:
// the tag, the address, a serial, two times and the working key (PROTOCOL.md
// §7). It checks no signature, no date against a clock, and nothing against
// an identity.
func parseCertificate(statement []byte) (*Certificate, Address, error) {
	work, err := CertificateKey(statement)
	if err != nil {
		return nil, Address{}, err
	}
	lines, _ := certificateLines(statement)
	a, err := ParseAddress(lines[1])
	if err != nil {
		return nil, Address{}, fmt.Errorf("%w: line 2 is not an address", ErrCertificate)
	}
	serial, ok := parseSerial([]byte(lines[2]))
	if !ok {
		return nil, Address{}, fmt.Errorf("%w: its serial is not from 1 to 2^53 − 1", ErrCertificate)
	}
	after, err := ParseTime(lines[3])
	if err != nil {
		return nil, Address{}, fmt.Errorf("%w: valid after is not a time", ErrCertificate)
	}
	before, err := ParseTime(lines[4])
	if err != nil {
		return nil, Address{}, fmt.Errorf("%w: valid before is not a time", ErrCertificate)
	}
	return &Certificate{statement: bytes.Clone(statement), serial: serial, after: after, before: before, work: work}, a, nil
}

// CheckCertificate checks a certificate, statement and the identity's
// signature over it, by every rule of PROTOCOL.md §7 at now, its dates last
// (§5.4 step 3): the statement in its form, line 2 the identity's address, a
// working key of ML-DSA-87 that is not the identity key, a lifetime of at most
// MaxCertificateLifetime, the identity's signature, then valid after ≤ now <
// valid before. A certificate is checked against the verifier's own clock,
// never a time someone else states.
func CheckCertificate(id *Identity, statement, signature []byte, now time.Time) (*Certificate, error) {
	c, err := CheckCertificateRecord(id, statement, signature)
	if err != nil {
		return nil, err
	}
	if err := c.checkAt(now); err != nil {
		return nil, err
	}
	return c, nil
}

// checkAt checks the rules of a certificate that are its dates: it runs no
// longer than MaxCertificateLifetime, and is valid at now (ValidAt), checked
// last (PROTOCOL.md §5.4 step 3).
func (c *Certificate) checkAt(now time.Time) error {
	if c.Lifetime() > MaxCertificateLifetime {
		return fmt.Errorf("%w: it runs longer than 45 days and an hour", ErrCertificate)
	}
	return c.ValidAt(now)
}

// CheckCertificateRecord checks a certificate as CheckCertificate does, by
// every rule but its dates: its window at a clock, and how long it runs. It is
// what a mailbox asks of its own record at its server (PROTOCOL.md §12.4):
// which serial it stands at, and whether its identity signed it. A
// certificate's dates bind what is signed under it, never a renewal past it,
// so a record its server took is never one its mailbox cannot renew past for
// a date: one made for longer than the rule allows among them.
func CheckCertificateRecord(id *Identity, statement, signature []byte) (*Certificate, error) {
	c, a, err := parseCertificate(statement)
	if err != nil {
		return nil, err
	}
	if a != id.Address() {
		return nil, fmt.Errorf("%w: its principal is not the mailbox's address", ErrCertificate)
	}
	if c.work.Equal(id.PublicKey()) {
		return nil, fmt.Errorf("%w: the working key is the identity key", ErrCertificate)
	}
	if err := Verify(id.PublicKey(), statement, signature); err != nil {
		return nil, fmt.Errorf("%w: the identity's signature on it does not verify", ErrCertificate)
	}
	c.signature = bytes.Clone(signature)
	return c, nil
}

// ValidAt checks the certificate's dates at now: ErrCertificateNotBegun
// before valid after, ErrCertificateEnded at valid before or later.
func (c *Certificate) ValidAt(now time.Time) error {
	switch unix := now.Unix(); {
	case unix < c.after.Unix():
		return ErrCertificateNotBegun
	case unix >= c.before.Unix():
		return ErrCertificateEnded
	}
	return nil
}

// Serial returns the certificate's serial. The identity gives each a higher
// one than the last; holding a certificate to that order is the caller's.
func (c *Certificate) Serial() uint64 { return c.serial }

// NotAfter returns valid before: the first moment the certificate is no
// longer valid.
func (c *Certificate) NotAfter() time.Time { return c.before }

// NotBefore returns valid after: the moment the certificate begins.
func (c *Certificate) NotBefore() time.Time { return c.after }

// Lifetime is how long the certificate runs: its valid-before less its
// valid-after, which a server holds to its maximum (PROTOCOL.md §11.7).
func (c *Certificate) Lifetime() time.Duration { return c.before.Sub(c.after) }

// SignsMessages reports whether a message may still be signed under the
// certificate at now: it has more than TTL left, so it outlasts the message,
// which may wait that long to be read.
func (c *Certificate) SignsMessages(now time.Time) bool { return c.before.Sub(now) > TTL }

// WorkingKey returns the key the certificate is for.
func (c *Certificate) WorkingKey() *mldsa.PublicKey { return c.work }

// Statement returns the certificate's statement, exactly as signed. Two
// certificates are the same certificate when their statements are the same
// bytes, whatever their signatures (PROTOCOL.md §7).
func (c *Certificate) Statement() []byte { return bytes.Clone(c.statement) }

// Signature returns the identity's signature over the statement, as it was
// given.
func (c *Certificate) Signature() []byte { return bytes.Clone(c.signature) }

// Same reports whether c and d are the same certificate: their statements are
// the same bytes.
func (c *Certificate) Same(d *Certificate) bool { return bytes.Equal(c.statement, d.statement) }

// NewCertificate makes the certificate of serial for the working key work,
// signed by identity, the private key of id, running for lifetime from MaxSkew
// before now (PROTOCOL.md §7): so a verifier whose clock is behind this one
// takes it at once.
func NewCertificate(id *Identity, identity *mldsa.PrivateKey, work *mldsa.PublicKey, serial uint64, now time.Time, lifetime time.Duration) (*Certificate, error) {
	if err := id.CheckKey(identity); err != nil {
		return nil, err
	}
	statement, err := NewCertificateStatement(id.Address(), work, serial, now, lifetime)
	if err != nil {
		return nil, err
	}
	signature, err := Sign(identity, statement)
	if err != nil {
		return nil, err
	}
	return CheckCertificate(id, statement, signature, now)
}

// NewCertificateStatement is the statement of a certificate of serial for the
// working key work of the mailbox a, made at now and running for lifetime:
// valid after is MaxSkew before now, in whole seconds (PROTOCOL.md §7).
func NewCertificateStatement(a Address, work *mldsa.PublicKey, serial uint64, now time.Time, lifetime time.Duration) ([]byte, error) {
	after := now.UTC().Truncate(time.Second).Add(-MaxSkew)
	return CertificateStatement(a, serial, after, after.Add(max(lifetime, 0).Truncate(time.Second)), work)
}

// SerialAt is the serial a client gives a certificate it makes at now, for a
// mailbox whose highest serial it knows of is above, or 0 if it knows of none:
// the seconds since 1970 at its own clock, or one above that serial when the
// clock gives nothing higher (PROTOCOL.md §7).
//
// An identity is a key, and a key keeps no record of what it signed: a mailbox
// restored from its identity alone knows only what a server shows it, which
// may be an older record, and no server has seen a certificate that was made
// and not yet published. The clock is what such a mailbox still has. Numbered by
// it, the certificate made later has the higher serial whichever machine made
// the earlier one, so the serials below a new certificate are those of every
// certificate made before it, known to its maker or not.
//
// A verifier never reads a serial as a time. It compares two of them, and a
// higher one is later: so a clock that reads behind, or one that once read
// ahead, still gives a serial that rises, by one.
func SerialAt(now time.Time, above uint64) uint64 {
	return max(uint64(max(now.Unix(), 0)), above+1)
}

// CertificateBegan returns valid after of a certificate statement, read by
// its form alone: the moment to verify a signature under it at, when the
// question is whether the identity ever certified its key, and not whether it
// is good now. A refused message's Findings ask that (whoMade).
func CertificateBegan(statement []byte) (time.Time, error) {
	c, _, err := parseCertificate(statement)
	if err != nil {
		return time.Time{}, err
	}
	return c.after, nil
}
