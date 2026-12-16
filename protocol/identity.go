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

// IdentityTag is line 1 of every v1 identity document.
const IdentityTag = "dromas-v1"

// IdentitySize is the size of every identity document, exactly: the tag
// line, then the SubjectPublicKeyInfo of an ML-DSA-87 key, 22 bytes of DER
// before the 2,592-byte key.
const IdentitySize = len(IdentityTag) + 1 + 22 + mldsa.MLDSA87PublicKeySize

// oidMLDSA87 is id-ml-dsa-87 (RFC 9881 §2), the algorithm of the one key type.
var oidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}

// Every ParseIdentity error wraps one of these: the document breaks its
// format, or it is a well-formed document of a key type this package does not
// define. A server answers the first with identity_mismatch and the second
// with unsupported_key_type. A working key on a certificate's line 6 is read
// by the same rule, with the same two errors (PROTOCOL.md §7).
var (
	ErrIdentityFormat = errors.New("not an identity document")
	ErrIdentityType   = errors.New("an identity key type this client does not verify")
)

// Identity is a mailbox's identity: its identity document, the ML-DSA-87 key
// in it, and the address that document hashes to.
type Identity struct {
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

// ParseIdentity parses an identity document: IdentityTag and LF, then the DER
// SubjectPublicKeyInfo of an ML-DSA-87 key (parsePublicKey), and nothing
// after (PROTOCOL.md §4.1).
//
// A document whose SubjectPublicKeyInfo is well-formed DER of another
// algorithm is ErrIdentityType: nothing is wrong with it, and nothing it
// signed can be checked here. Anything else is ErrIdentityFormat.
func ParseIdentity(doc []byte) (*Identity, error) {
	der, ok := bytes.CutPrefix(doc, []byte(IdentityTag+"\n"))
	if !ok {
		return nil, fmt.Errorf("%w: it is %q and LF, then a public key's DER SubjectPublicKeyInfo", ErrIdentityFormat, IdentityTag)
	}
	key, err := parsePublicKey(der)
	if err != nil {
		return nil, err
	}
	return &Identity{doc: bytes.Clone(doc), key: key, addr: AddressOf(doc)}, nil
}

// parsePublicKey reads the DER SubjectPublicKeyInfo of an ML-DSA-87 key
// (RFC 9881: id-ml-dsa-87, its parameters absent), in its one encoding, the
// bytes crypto/x509 writes for the key it reads, and nothing after. A key has
// no checks: FIPS 204's pkDecode takes every 2,592-byte string. A
// SubjectPublicKeyInfo that is well-formed DER of another algorithm is
// ErrIdentityType; anything else is ErrIdentityFormat.
func parsePublicKey(der []byte) (*mldsa.PublicKey, error) {
	var info spki
	if rest, err := asn1.Unmarshal(der, &info); err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("%w: it is not one DER SubjectPublicKeyInfo", ErrIdentityFormat)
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
	return key, nil
}

// NewIdentity builds the identity document of an ML-DSA-87 public key and
// parses it, with every check ParseIdentity makes.
func NewIdentity(pub *mldsa.PublicKey) (*Identity, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return ParseIdentity(append([]byte(IdentityTag+"\n"), der...))
}

// Document returns the identity document, exactly as hashed.
func (id *Identity) Document() []byte { return bytes.Clone(id.doc) }

// Address returns the address: the SHA-384 of the identity document.
func (id *Identity) Address() Address { return id.addr }

// PublicKey returns the identity key, for verifying its signatures.
func (id *Identity) PublicKey() *mldsa.PublicKey { return id.key }

// errOtherKey is a private key that is not the key of an identity document.
var errOtherKey = errors.New("the private key is not the identity document's key: its public key, derived from its seed, is another")

// CheckKey reports whether key is the identity's own: its public key, derived
// again from its seed, is the document's, byte for byte.
func (id *Identity) CheckKey(key *mldsa.PrivateKey) error {
	if !key.PublicKey().Equal(id.key) {
		return errOtherKey
	}
	return nil
}
