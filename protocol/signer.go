package protocol

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"time"
)

// A mailbox's statements, passes and messages are signed by one of two forms
// of signer (PROTOCOL.md §5): the identity key itself, which ranks 0, or a
// working key under a certificate the identity made, which ranks at the
// certificate's serial. A signed object names its signer, and the certificate
// travels beside it where its verifier keeps none (§5.2): a verifier finds the
// key by that name alone, never by trying keys. A verifier takes the
// identity's signature always, and a certificate above the revocation of
// certificates it holds for the address, every certificate where it holds
// none. Certificates and revocations are signed by the identity, and are never
// ranked.

// Signer is the key a signature that verified was made by: the identity, or a
// working key under a certificate.
type Signer struct {
	cert *Certificate
}

// Certificate returns the certificate the signature was made under, or nil
// for the identity's own signature.
func (s *Signer) Certificate() *Certificate { return s.cert }

// Identity reports whether the identity made the signature itself.
func (s *Signer) Identity() bool { return s.cert == nil }

// Rank is where the signer stands in its mailbox's order (PROTOCOL.md §5): 0
// for the identity, the certificate's serial for a working key.
func (s *Signer) Rank() uint64 {
	if s.cert == nil {
		return 0
	}
	return s.cert.Serial()
}

// IdentitySigner is the identity's own signer, for a caller that holds an
// identity's signature by other means: its own record.
func IdentitySigner() *Signer { return &Signer{} }

// CertificateSigner is the signer of a certificate a caller has checked: a
// server's current certificate, under which it takes a pass.
func CertificateSigner(c *Certificate) *Signer { return &Signer{cert: c} }

// ErrRevokedSigner is a signature under a certificate the address's
// revocation of certificates covers: one at or below it.
var ErrRevokedSigner = errors.New("signed under a certificate the address's revocation of its certificates covers")

// Admits holds a signer of an address's statement, pass or message to the
// revocation of its certificates its holder keeps, held, nil for none: the
// identity is always taken, and a certificate at or below held is
// ErrRevokedSigner (PROTOCOL.md §5.1). A revocation of certificates never
// covers the identity: only revoking the address ends it.
func Admits(held *RevokedCertificates, s *Signer) error {
	if s.cert != nil && held != nil && held.Revokes(s.Rank()) {
		return ErrRevokedSigner
	}
	return nil
}

// errCertificatePair is a certificate without the identity's signature
// beside it, or the signature without its certificate.
var errCertificatePair = fmt.Errorf("%w: a certificate travels with the identity's signature over it, or neither does", ErrCertificate)

// VerifySigned verifies signature over message by the steps of PROTOCOL.md
// §5.4: by the identity id where certificate and certificateSignature are
// both empty, and otherwise under that certificate, checked by every rule of
// §7 at now (CheckCertificate). It returns the signer; holding it to the
// revocation of certificates is the caller's (Admits), and so is holding a
// rank the signed object names to the signer's.
func VerifySigned(id *Identity, message, signature, certificate, certificateSignature []byte, now time.Time) (*Signer, error) {
	return verifySigned(id, message, signature, certificate, certificateSignature, func(stmt, sig []byte) (*Certificate, error) {
		return CheckCertificate(id, stmt, sig, now)
	})
}

// verifySigned is VerifySigned with the certificate held to check.
func verifySigned(id *Identity, message, signature, certificate, certificateSignature []byte, check func(stmt, sig []byte) (*Certificate, error)) (*Signer, error) {
	if len(certificate) == 0 != (len(certificateSignature) == 0) {
		return nil, errCertificatePair
	}
	// Step 1: the length of the key type's signatures, before any other check.
	if len(signature) != SignatureSize {
		return nil, ErrSignatureSize
	}
	if len(certificate) == 0 {
		if err := Verify(id.PublicKey(), message, signature); err != nil {
			return nil, err
		}
		return &Signer{}, nil
	}
	cert, err := check(certificate, certificateSignature)
	if err != nil {
		return nil, err
	}
	if err := Verify(cert.WorkingKey(), message, signature); err != nil {
		return nil, err
	}
	return &Signer{cert: cert}, nil
}

// StatementHash is how a send names the statement it was sealed to
// (PROTOCOL.md §11.10): the SHA-256 of the statement's bytes as served, never
// of its signature or its certificate, in lowercase hex.
func StatementHash(statement []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(statement))
}
