// Package sign holds a mailbox's keys, and is the one place they sign
// (TestOnlySignSigns). The identity signs whatever the mailbox signs, at any
// time: its prekey statements, passes and messages, the certificates it gives
// working keys, and its revocations. A working key under a certificate the
// identity made signs statements, passes and messages (PROTOCOL.md §5).
//
// Every signature asks the mailbox, at the moment it is made, whether it holds
// its own revocation, and is refused if it does (PROTOCOL.md §12.5): no path, a
// new one included, signs around that check.
//
// The identity's private key is had only when a signature needs it, after that
// check (Unlock), and is held until Forget. Each key is held to the public key
// it signs for, derived again from its seed (protocol.Identity.CheckKey).
package sign

import (
	"crypto/mldsa"
	"errors"
	"sync"
	"time"

	"github.com/dromas-dev/dromas-client/protocol"
)

// Finished returns why the mailbox may sign nothing more, or nil.
type Finished func() error

// Unlock gives the identity's private key.
type Unlock func() (*mldsa.PrivateKey, error)

// Identity is a mailbox's identity key: its identity document, and how its
// private key is had when a signature needs it.
type Identity struct {
	id       *protocol.Identity
	unlock   Unlock
	finished Finished

	mu  sync.Mutex
	key *mldsa.PrivateKey
}

// NewIdentity holds the identity id, its private key had from unlock at the
// first signature, for a mailbox that says whether it is finished.
func NewIdentity(id *protocol.Identity, unlock Unlock, finished Finished) *Identity {
	return &Identity{id: id, unlock: unlock, finished: finished}
}

// PublicKey is the identity's public key.
func (k *Identity) PublicKey() *mldsa.PublicKey { return k.id.PublicKey() }

// signer is the identity's private key, unlocked at the first call after New or
// Forget, and only after the mailbox says it is not finished, so a finished
// mailbox reads no key. A key that is not the identity's own signs nothing.
func (k *Identity) signer() (*mldsa.PrivateKey, error) {
	if err := k.finished(); err != nil {
		return nil, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.key != nil {
		return k.key, nil
	}
	key, err := k.unlock()
	if err != nil {
		return nil, err
	}
	if err := k.id.CheckKey(key); err != nil {
		return nil, err
	}
	k.key = key
	return k.key, nil
}

// NotSigning are the methods of the signers that sign nothing: every other
// method signs, and asks the mailbox first (TestEverySignatureAsksTheMailbox).
var NotSigning = []string{"PublicKey", "Forget", "Certificate"}

// Forget lets go of the private key, so the next signature unlocks it again.
func (k *Identity) Forget() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.key = nil
}

// Certify signs a certificate of the working key work, of serial n, made at
// now and running for lifetime (protocol.NewCertificate).
func (k *Identity) Certify(work *mldsa.PublicKey, n uint64, now time.Time, lifetime time.Duration) (*protocol.Certificate, error) {
	key, err := k.signer()
	if err != nil {
		return nil, err
	}
	return protocol.NewCertificate(k.id, key, work, n, now, lifetime)
}

// Revocation signs the revocation of the address a (protocol.SignRevocation).
func (k *Identity) Revocation(a protocol.Address) ([]byte, error) {
	key, err := k.signer()
	if err != nil {
		return nil, err
	}
	return protocol.SignRevocation(key, a)
}

// RevokedCertificates signs the revocation of certificates r
// (protocol.SignRevokedCertificates).
func (k *Identity) RevokedCertificates(r *protocol.RevokedCertificates) ([]byte, error) {
	key, err := k.signer()
	if err != nil {
		return nil, err
	}
	return protocol.SignRevokedCertificates(key, r)
}

// Statement signs prekey statement p, whose rank is the identity's, 0.
func (k *Identity) Statement(p *protocol.Prekey) ([]byte, error) {
	key, err := k.signer()
	if err != nil {
		return nil, err
	}
	return statement(key, 0, k.finished, p)
}

// Message signs an envelope's line, one that carries no certificate.
func (k *Identity) Message(line []byte) ([]byte, error) {
	key, err := k.signer()
	if err != nil {
		return nil, err
	}
	return message(key, k.finished, line)
}

// Pass signs a pass of the mailbox a at rank 0, for the server named server,
// dated now (protocol.NewPass).
func (k *Identity) Pass(a protocol.Address, server string, now time.Time) (string, time.Time, error) {
	key, err := k.signer()
	if err != nil {
		return "", time.Time{}, err
	}
	return pass(key, 0, k.finished, a, server, now)
}

// Work is a working key under its certificate: it signs the mailbox's prekey
// statements, passes and messages, each naming the certificate as its signer
// (PROTOCOL.md §5.2).
type Work struct {
	key      *mldsa.PrivateKey
	cert     *protocol.Certificate
	finished Finished
}

// errNotCertified is a working key that is not the key its certificate
// certifies.
var errNotCertified = errors.New("the working key is not the key its certificate certifies")

// NewWork holds key, a working key under its certificate cert, for a mailbox
// that says whether it is finished. A key that is not the one cert certifies
// is refused.
func NewWork(key *mldsa.PrivateKey, cert *protocol.Certificate, finished Finished) (*Work, error) {
	if !key.PublicKey().Equal(cert.WorkingKey()) {
		return nil, errNotCertified
	}
	return &Work{key: key, cert: cert, finished: finished}, nil
}

// Certificate is the certificate the working key signs under.
func (k *Work) Certificate() *protocol.Certificate { return k.cert }

// Statement signs prekey statement p, whose rank is the certificate's serial.
func (k *Work) Statement(p *protocol.Prekey) ([]byte, error) {
	return statement(k.key, k.cert.Serial(), k.finished, p)
}

// Message signs an envelope's line, one that carries this certificate.
func (k *Work) Message(line []byte) ([]byte, error) {
	return message(k.key, k.finished, line)
}

// Pass signs a pass of the mailbox a at the certificate's serial, for the
// server named server, dated now (protocol.NewPass).
func (k *Work) Pass(a protocol.Address, server string, now time.Time) (string, time.Time, error) {
	return pass(k.key, k.cert.Serial(), k.finished, a, server, now)
}

// errOtherRank is a prekey statement that names a rank other than its
// signer's.
var errOtherRank = errors.New("the prekey statement names a rank that is not its signer's")

func statement(key *mldsa.PrivateKey, rank uint64, finished Finished, p *protocol.Prekey) ([]byte, error) {
	if err := finished(); err != nil {
		return nil, err
	}
	if p.Rank != rank {
		return nil, errOtherRank
	}
	return protocol.Sign(key, p.Statement())
}

func message(key *mldsa.PrivateKey, finished Finished, line []byte) ([]byte, error) {
	if err := finished(); err != nil {
		return nil, err
	}
	return protocol.Sign(key, line)
}

func pass(key *mldsa.PrivateKey, rank uint64, finished Finished, a protocol.Address, server string, now time.Time) (string, time.Time, error) {
	if err := finished(); err != nil {
		return "", time.Time{}, err
	}
	return protocol.NewPass(key, a, rank, server, now)
}
