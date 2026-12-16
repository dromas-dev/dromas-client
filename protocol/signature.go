package protocol

import (
	"crypto/mldsa"
	"errors"
	"fmt"
)

// A mailbox's keys are ML-DSA-87 keys (FIPS 204), and every signature is pure
// ML-DSA-87 with the empty context string, as RFC 9881 §3 and RFC 9882 §3.2
// profile it: what a signature is for is in the bytes it signs, each
// statement's tag line and address, or an envelope's line of JSON (PROTOCOL.md
// §3.2). Sign and Verify are the one place a signature is made and the one
// place one is checked; nothing else here calls crypto/mldsa's Sign or Verify.

// SignatureSize is the size of every signature, exactly: FIPS 204 Table 2's
// for ML-DSA-87. A signature of any other length is refused before it is
// verified.
const SignatureSize = mldsa.MLDSA87SignatureSize

// ErrSignature is a signature that does not verify: one of another length
// than SignatureSize (ErrSignatureSize), or one FIPS 204's ML-DSA.Verify
// refuses for the key, the message and the empty context.
var (
	ErrSignature     = errors.New("the signature does not verify")
	ErrSignatureSize = fmt.Errorf("%w: an ML-DSA-87 signature is %d bytes", ErrSignature, SignatureSize)
)

// errNotMLDSA87 is a key of another ML-DSA parameter set given to sign or verify.
var errNotMLDSA87 = errors.New("the key is not an ML-DSA-87 key")

// Sign signs message with key: pure ML-DSA-87, hedged (FIPS 204 §3.4:
// crypto/mldsa draws fresh randomness for each signature, so two signatures of
// one message differ), with the empty context string. It is the one signer;
// package sign calls it for a mailbox's keys.
func Sign(key *mldsa.PrivateKey, message []byte) ([]byte, error) {
	if key.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, errNotMLDSA87
	}
	return key.Sign(nil, message, &mldsa.Options{})
}

// Verify verifies signature over message by pub: exactly SignatureSize bytes
// (FIPS 204 §3.6.2), then FIPS 204's ML-DSA.Verify with the empty context
// string. Every refusal wraps ErrSignature.
func Verify(pub *mldsa.PublicKey, message, signature []byte) error {
	if pub.Parameters() != mldsa.MLDSA87() {
		return errNotMLDSA87
	}
	if len(signature) != SignatureSize {
		return ErrSignatureSize
	}
	if err := mldsa.Verify(pub, message, signature, &mldsa.Options{}); err != nil {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}
	return nil
}
