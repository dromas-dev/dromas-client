package protocol

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
)

// A mailbox's keys are ML-DSA-87 keys (FIPS 204), and every signature is pure
// ML-DSA-87 with the empty context string, as RFC 9881 §3 and RFC 9882 §3.2
// profile it: what a signature is for is in the bytes it signs, each
// statement's tag line and address (PROTOCOL.md §3.2). SignMLDSA and
// VerifyMLDSA are the one place a signature is made and the one place one is
// checked; nothing else here calls crypto/mldsa's Sign or Verify.

// MLDSASignatureSize is the size of every signature, exactly: FIPS 204 Table 2's
// for ML-DSA-87. A signature of any other length is refused before it is
// verified.
const MLDSASignatureSize = mldsa.MLDSA87SignatureSize

// MLDSAIdentitySize is the size of every identity document, exactly: the tag
// line, then the SubjectPublicKeyInfo of an ML-DSA-87 key, 22 bytes of DER
// before the 2,592-byte key.
const MLDSAIdentitySize = len(IdentityTag) + 1 + 22 + mldsa.MLDSA87PublicKeySize

// oidMLDSA87 is id-ml-dsa-87 (RFC 9881 §2), the algorithm of the one key type.
var oidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}

// ErrMLDSASignature is a signature that does not verify: one of another length
// than MLDSASignatureSize (ErrMLDSASignatureSize), or one FIPS 204's
// ML-DSA.Verify refuses for the key, the message and the empty context.
var (
	ErrMLDSASignature     = errors.New("the signature does not verify")
	ErrMLDSASignatureSize = fmt.Errorf("%w: an ML-DSA-87 signature is %d bytes", ErrMLDSASignature, MLDSASignatureSize)
)

// errNotMLDSA87 is a key of another ML-DSA parameter set given to sign or verify.
var errNotMLDSA87 = errors.New("the key is not an ML-DSA-87 key")

// SignMLDSA signs message with key: pure ML-DSA-87, hedged (FIPS 204 §3.4:
// crypto/mldsa draws fresh randomness for each signature, so two signatures of
// one message differ), with the empty context string. It is the one signer;
// package sign calls it for a mailbox's keys.
func SignMLDSA(key *mldsa.PrivateKey, message []byte) ([]byte, error) {
	if key.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, errNotMLDSA87
	}
	return key.Sign(nil, message, &mldsa.Options{})
}

// VerifyMLDSA verifies signature over message by pub: exactly
// MLDSASignatureSize bytes (FIPS 204 §3.6.2), then FIPS 204's ML-DSA.Verify
// with the empty context string. Every refusal wraps ErrMLDSASignature.
func VerifyMLDSA(pub *mldsa.PublicKey, message, signature []byte) error {
	if pub.Parameters() != mldsa.MLDSA87() {
		return errNotMLDSA87
	}
	if len(signature) != MLDSASignatureSize {
		return ErrMLDSASignatureSize
	}
	if err := mldsa.Verify(pub, message, signature, &mldsa.Options{}); err != nil {
		return fmt.Errorf("%w: %v", ErrMLDSASignature, err)
	}
	return nil
}

// MLDSAIdentity is a mailbox's identity: its identity document, the ML-DSA-87
// key in it, and the address that document hashes to.
type MLDSAIdentity struct {
	doc  []byte
	key  *mldsa.PublicKey
	addr Address
}

// spki is a SubjectPublicKeyInfo (RFC 5280 §4.1.2.7) as encoding/asn1 reads
// one: enough to read the algorithm of a key of any type.
type spki struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// ParseMLDSAIdentity parses an identity document: IdentityTag and LF, then the
// DER SubjectPublicKeyInfo of an ML-DSA-87 key (RFC 9881: id-ml-dsa-87, its
// parameters absent), in its one encoding, the bytes crypto/x509 writes for
// the key it reads, and nothing after. A key has no checks: FIPS 204's
// pkDecode takes every 2,592-byte string.
//
// A document whose SubjectPublicKeyInfo is well-formed DER of another
// algorithm is ErrIdentityType: nothing is wrong with it, and nothing it
// signed can be checked here. Anything else is ErrIdentityFormat.
func ParseMLDSAIdentity(doc []byte) (*MLDSAIdentity, error) {
	der, ok := bytes.CutPrefix(doc, []byte(IdentityTag+"\n"))
	if !ok {
		return nil, fmt.Errorf("%w: it is %q and LF, then a public key's DER SubjectPublicKeyInfo", ErrIdentityFormat, IdentityTag)
	}
	var info spki
	if rest, err := asn1.Unmarshal(der, &info); err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("%w: what follows the tag line is not one DER SubjectPublicKeyInfo", ErrIdentityFormat)
	}
	if !info.Algorithm.Algorithm.Equal(oidMLDSA87) {
		return nil, ErrIdentityType
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIdentityFormat, err)
	}
	key := pub.(*mldsa.PublicKey) // id-ml-dsa-87 parses as no other type
	if again, err := x509.MarshalPKIXPublicKey(key); err != nil || !bytes.Equal(again, der) {
		return nil, fmt.Errorf("%w: the SubjectPublicKeyInfo is not in its one encoding", ErrIdentityFormat)
	}
	return &MLDSAIdentity{doc: bytes.Clone(doc), key: key, addr: AddressOf(doc)}, nil
}

// NewMLDSAIdentity builds the identity document of an ML-DSA-87 public key and
// parses it, with every check ParseMLDSAIdentity makes.
func NewMLDSAIdentity(pub *mldsa.PublicKey) (*MLDSAIdentity, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return ParseMLDSAIdentity(append([]byte(IdentityTag+"\n"), der...))
}

// Document returns the identity document, exactly as hashed.
func (id *MLDSAIdentity) Document() []byte { return bytes.Clone(id.doc) }

// Address returns the address: the SHA-384 of the identity document.
func (id *MLDSAIdentity) Address() Address { return id.addr }

// PublicKey returns the identity key, for verifying its signatures.
func (id *MLDSAIdentity) PublicKey() *mldsa.PublicKey { return id.key }

// errOtherKey is a private key that is not the key of an identity document.
var errOtherKey = errors.New("the private key is not the identity document's key: its public key, derived from its seed, is another")

// CheckKey reports whether key is the identity's own: its public key, derived
// again from its seed, is the document's, byte for byte.
func (id *MLDSAIdentity) CheckKey(key *mldsa.PrivateKey) error {
	if !key.PublicKey().Equal(id.key) {
		return errOtherKey
	}
	return nil
}
