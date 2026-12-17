package protocol

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	encoding_asn1 "encoding/asn1"
	"errors"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// IdentityTag is line 1 of every identity document: it names the document's
// format, never the protocol's version (PROTOCOL.md §4.1).
const IdentityTag = "dromas-identity-v1"

// IdentitySize is the size of every identity document, exactly: the tag
// line, then the SubjectPublicKeyInfo of an ML-DSA-87 key, 22 bytes of DER
// before the 2,592-byte key.
const IdentitySize = len(IdentityTag) + 1 + 22 + mldsa.MLDSA87PublicKeySize

// oidMLDSA87 is id-ml-dsa-87 (RFC 9881 §2), the algorithm of the one key type.
var oidMLDSA87 = mustOID(2, 16, 840, 1, 101, 3, 4, 3, 19)

func mustOID(arcs ...uint64) x509.OID {
	o, err := x509.OIDFromInts(arcs)
	if err != nil {
		panic(err)
	}
	return o
}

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
// no checks: FIPS 204's pkDecode takes every 2,592-byte string. Another
// algorithm's SubjectPublicKeyInfo in DER (algorithmOf) is ErrIdentityType;
// anything else is ErrIdentityFormat.
func parsePublicKey(der []byte) (*mldsa.PublicKey, error) {
	alg, ok := algorithmOf(der)
	if !ok {
		return nil, fmt.Errorf("%w: it is not one DER SubjectPublicKeyInfo", ErrIdentityFormat)
	}
	if !alg.Equal(oidMLDSA87) {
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

// algorithmOf reads a SubjectPublicKeyInfo (RFC 5280 §4.1.2.7) in DER as far
// as a reader that does not know its algorithm can, and returns that
// algorithm's OID: one SEQUENCE of an AlgorithmIdentifier and a BIT STRING,
// with nothing after either; the AlgorithmIdentifier an OID in DER, its arcs
// of any size, then at most one element, the parameters, whose contents only
// that algorithm defines and which are not read (PROTOCOL.md §4.1).
func algorithmOf(der []byte) (x509.OID, bool) {
	var info, algID, oid, params cryptobyte.String
	var key encoding_asn1.BitString
	var tag cbasn1.Tag
	in := cryptobyte.String(der)
	if !in.ReadASN1(&info, cbasn1.SEQUENCE) || !in.Empty() ||
		!info.ReadASN1(&algID, cbasn1.SEQUENCE) || !info.ReadASN1BitString(&key) || !info.Empty() ||
		!algID.ReadASN1(&oid, cbasn1.OBJECT_IDENTIFIER) ||
		!algID.Empty() && (!algID.ReadAnyASN1Element(&params, &tag) || !algID.Empty()) {
		return x509.OID{}, false
	}
	var alg x509.OID
	if alg.UnmarshalBinary(oid) != nil {
		return x509.OID{}, false
	}
	return alg, true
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
