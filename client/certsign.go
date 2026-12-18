package client

import (
	"crypto/mldsa"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/dromas-dev/dromas-client/client/internal/sign"
	"github.com/dromas-dev/dromas-client/protocol"
)

// The identity holder of a mailbox whose identity is kept elsewhere makes
// each of its certificates (PROTOCOL.md §12.7 step 2), as ssh-keygen -s
// certifies a public key with a CA's key: [Certify] reads the identity key
// file and the working key's public key file the mailbox gave, and writes the
// certificate's statement and the identity's signature over it beside that
// file, numbered and dated by this machine's clock. It needs no mailbox, no
// configuration and no server.

// CertifyOptions is what [Certify] is given.
type CertifyOptions struct {
	// IdentityFile is the identity key file: its seed alone, the PKCS #8 PEM
	// file protocol.ParseKey reads, or that file wrapped by age -p.
	IdentityFile string
	// PublicKeyFile is the working key's public key file, as openssl pkey
	// -pubout writes it: the request.pub dromas cert request names.
	PublicKeyFile string
	// Serial is the certificate's serial; zero is this machine's clock, in
	// seconds since 1970 (PROTOCOL.md §7).
	Serial uint64
	// Lifetime is how long the certificate runs, valid before less valid
	// after, by [CertificateLifetimeRule]; zero is
	// protocol.MaxCertificateLifetime.
	Lifetime time.Duration
	// Now is the clock; time.Now if nil.
	Now func() time.Time
	// Passphrase, if not nil, is asked for the passphrase of an identity key
	// file age -p wrapped, as Options.Passphrase is.
	Passphrase func(file string) ([]byte, error)
}

// Certified is a certificate [Certify] made, and the files it wrote.
type Certified struct {
	// Address is the mailbox's address, the certificate's principal, derived
	// from the identity key.
	Address protocol.Address
	// Certificate is the certificate, checked by every rule of PROTOCOL.md §7.
	Certificate *protocol.Certificate
	// StatementFile holds the certificate's statement, and SignatureFile the
	// identity's signature over it: the two files dromas cert install takes.
	StatementFile, SignatureFile string
}

// Certify makes the certificate of the working key in o.PublicKeyFile for the
// identity in o.IdentityFile, and writes its statement and the identity's
// signature over it beside the public key file, as <stem>.cert and
// <stem>.cert.sig, where <stem> is that file's name without .pub: what the
// stock recipe of PROTOCOL.md §12.7 writes. The statement is the one §7 has
// its maker write: the identity's address, the serial, valid after the skew
// allowance before now, and valid before the lifetime after that. The
// identity signs it through the one signing package, hedged, and the
// certificate is checked by every rule of §7 before anything is written.
//
// It refuses a working key that is the identity key, or not an ML-DSA-87
// key (mldsa87-spki, PROTOCOL.md §4.1), a serial above protocol.MaxSerial,
// and a lifetime that breaks [CertificateLifetimeRule].
func Certify(o CertifyOptions) (*Certified, error) {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	life := o.Lifetime
	if life == 0 {
		life = protocol.MaxCertificateLifetime
	}
	if life <= protocol.TTL+protocol.MaxSkew || life > protocol.MaxCertificateLifetime || life%time.Second != 0 {
		return nil, refuse("%s, and %s is not", CertificateLifetimeRule, life)
	}
	if o.Serial > protocol.MaxSerial {
		return nil, refuse("a certificate serial is at most %d, and %d is not", uint64(protocol.MaxSerial), o.Serial)
	}
	key, err := readIdentityKey(o.IdentityFile, o.Passphrase)
	if err != nil {
		return nil, err
	}
	id, err := protocol.NewIdentity(key.PublicKey())
	if err != nil {
		return nil, err
	}
	work, err := readWorkingKey(o.PublicKeyFile)
	if err != nil {
		return nil, err
	}
	if work.Equal(id.PublicKey()) {
		return nil, refuse("the public key file %s holds the identity's own key, which no certificate certifies (PROTOCOL.md §7): the working key's public key file is the request.pub that dromas cert request names", o.PublicKeyFile)
	}
	at := now()
	serial := o.Serial
	if serial == 0 {
		serial = protocol.SerialAt(at, 0)
	}
	signer := sign.NewIdentity(id, func() (*mldsa.PrivateKey, error) { return key, nil }, func() error { return nil })
	cert, err := signer.Certify(work, serial, at, life)
	if err != nil {
		return nil, err
	}
	stem := strings.TrimSuffix(o.PublicKeyFile, ".pub")
	c := &Certified{Address: id.Address(), Certificate: cert, StatementFile: stem + ".cert", SignatureFile: stem + ".cert.sig"}
	if err := writeFile(c.StatementFile, cert.Statement()); err != nil {
		return nil, err
	}
	if err := writeFile(c.SignatureFile, cert.Signature()); err != nil {
		return nil, err
	}
	return c, nil
}

// readIdentityKey reads an identity key file away from any mailbox: held to
// the access a key file keeps (checkKeyFile), and unwrapped by a passphrase
// where age -p wrapped it.
func readIdentityKey(file string, passphrase func(string) ([]byte, error)) (*mldsa.PrivateKey, error) {
	raw, err := os.ReadFile(file) //nolint:gosec // the key file its owner named
	if err != nil {
		return nil, fmt.Errorf("the identity key file: %w", err)
	}
	if err := checkKeyFile(file); err != nil {
		return nil, err
	}
	if wrapped(raw) {
		if raw, err = unwrapKey(file, raw, passphrase); err != nil {
			return nil, err
		}
		defer clear(raw)
	}
	key, err := protocol.ParseKey(raw)
	if err != nil {
		return nil, fmt.Errorf("the identity key file %s: %w", file, err)
	}
	return key, nil
}

// readWorkingKey reads the working key's public key file a mailbox gave its
// identity holder: an ML-DSA-87 key, of the form mldsa87-spki, and no other
// (PROTOCOL.md §7, line 6).
func readWorkingKey(file string) (*mldsa.PublicKey, error) {
	pub, err := readPublicKey(file)
	if errors.Is(err, protocol.ErrIdentityType) {
		return nil, refuse("the public key file %s holds a key of another type than ML-DSA-87, the one working key type of an ML-DSA-87 identity (PROTOCOL.md §4.1, §7)", file)
	}
	if err != nil {
		return nil, fmt.Errorf("the working key's public key file: %w", err)
	}
	return pub, nil
}
