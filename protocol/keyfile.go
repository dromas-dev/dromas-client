package protocol

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// A private key file holds an ML-DSA-87 key as its seed alone: a PEM "PRIVATE
// KEY" block of an unencrypted PKCS #8 OneAsymmetricKey (RFC 5958) whose
// privateKey is the 32-byte seed, the seed-only form RFC 9881 §6 recommends.
// It is the file crypto/x509 writes and the one OpenSSL writes with
// "openssl genpkey -algorithm ML-DSA-87 -provparam ml-dsa.output_formats=seed-only".
// Only the seed is kept, so the public key is derived from it again at every
// load, and a key is held to the document it signs for (Identity.CheckKey).

// keyBlock is the PEM type of a private key file (RFC 7468 §10).
const keyBlock = "PRIVATE KEY"

// errKeyFile is every key file ParseKey refuses, with the command that
// writes one it takes.
var errKeyFile = errors.New(`a key file is an ML-DSA-87 key as its seed alone, the PKCS #8 PEM file "openssl genpkey -algorithm ML-DSA-87 -provparam ml-dsa.output_formats=seed-only" writes (OpenSSL's default form, the seed with the expanded key, is not read: "openssl pkey -provparam ml-dsa.output_formats=seed-only" writes it again as the seed alone)`)

// MarshalKey writes key as a private key file: the seed-only PKCS #8 of
// the key, in PEM.
func MarshalKey(key *mldsa.PrivateKey) ([]byte, error) {
	if key.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, errNotMLDSA87
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: keyBlock, Bytes: der}), nil
}

// ParseKey reads a private key file: one PEM "PRIVATE KEY" block with no
// headers and nothing after it, holding the seed-only PKCS #8 of an ML-DSA-87
// key in its one encoding, the bytes MarshalKey writes for that key. The
// key's public key is derived from the seed.
func ParseKey(file []byte) (*mldsa.PrivateKey, error) {
	block, rest := pem.Decode(file)
	if block == nil || block.Type != keyBlock || len(block.Headers) != 0 || len(rest) != 0 {
		return nil, fmt.Errorf("%w: the file is not one PEM %q block", errKeyFile, keyBlock)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errKeyFile, err)
	}
	key, ok := parsed.(*mldsa.PrivateKey)
	if !ok || key.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("%w: the file holds another type of key", errKeyFile)
	}
	if again, err := x509.MarshalPKCS8PrivateKey(key); err != nil || !bytes.Equal(again, block.Bytes) {
		return nil, fmt.Errorf("%w: the PKCS #8 is not in its one encoding", errKeyFile)
	}
	return key, nil
}

// publicBlock is the PEM type of a public key file (RFC 7468 §13).
const publicBlock = "PUBLIC KEY"

// MarshalPublicKey writes pub as a public key file: its SubjectPublicKeyInfo
// in PEM, as "openssl pkey -pubout" writes one.
func MarshalPublicKey(pub *mldsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: publicBlock, Bytes: der}), nil
}

// ParsePublicKey reads a public key file: one PEM "PUBLIC KEY" block with no
// headers and nothing after it, the SubjectPublicKeyInfo of an ML-DSA-87 key
// in its one encoding (PROTOCOL.md §4.1).
func ParsePublicKey(file []byte) (*mldsa.PublicKey, error) {
	block, rest := pem.Decode(file)
	if block == nil || block.Type != publicBlock || len(block.Headers) != 0 || len(rest) != 0 {
		return nil, fmt.Errorf("a public key file is one PEM %q block, as openssl pkey -pubout writes it", publicBlock)
	}
	return parsePublicKey(block.Bytes)
}
