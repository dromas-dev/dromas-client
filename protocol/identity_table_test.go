package protocol

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/hex"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The one type every mailbox must take is the spec's: the prefix PROTOCOL.md
// §4.1 gives an ML-DSA-87 SubjectPublicKeyInfo, in its ABNF, is the one
// crypto/x509 writes, and the document it makes is IdentitySize bytes, the
// size §4.1 states. So a type added here without the spec, or the spec's
// changed without the code, fails.
func TestTheMandatoryTypesAreTheSpecsTable(t *testing.T) {
	spec, err := os.ReadFile("../PROTOCOL.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^mldsa87-spki += %x([0-9A-F.]+)\n +%x([0-9A-F.]+) 2592OCTET$`).FindSubmatch(spec)
	if m == nil {
		t.Fatal("PROTOCOL.md §4.1 has no mldsa87-spki rule of a prefix and 2592OCTET")
	}
	prefix, err := hex.DecodeString(strings.ReplaceAll(string(m[1])+string(m[2]), ".", ""))
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(der, prefix) || len(der) != len(prefix)+mldsa.MLDSA87PublicKeySize {
		t.Errorf("§4.1's prefix is %x, and crypto/x509 writes %x", prefix, der[:len(der)-mldsa.MLDSA87PublicKeySize])
	}
	if !strings.Contains(string(spec), "`D` is exactly 2,633 bytes") || IdentitySize != 2633 {
		t.Errorf("§4.1 states another size of D than IdentitySize, %d", IdentitySize)
	}
}
