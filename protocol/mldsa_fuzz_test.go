package protocol

import (
	"bytes"
	"crypto/sha512"
	"encoding/pem"
	"errors"
	"testing"
)

// ParseMLDSAIdentity takes only a document in its one form: MLDSAIdentitySize
// bytes, the first 32 of them every document's, whose address is its SHA-384,
// and which is its own key's document written again. A refusal is
// ErrIdentityFormat or ErrIdentityType, never both, with no identity beside it.
func FuzzParseMLDSAIdentity(f *testing.F) {
	seeds(f, "mldsa/identity/*.doc", "mldsa/*/identity.doc")
	prefix := read(f, "mldsa/a/identity.doc")[:32]
	f.Fuzz(func(t *testing.T, doc []byte) {
		id, err := ParseMLDSAIdentity(doc)
		if err != nil {
			if id != nil {
				t.Fatal("refused, with an identity beside it")
			}
			if errors.Is(err, ErrIdentityFormat) == errors.Is(err, ErrIdentityType) {
				t.Fatalf("refused as %v", err)
			}
			return
		}
		switch {
		case len(doc) != MLDSAIdentitySize:
			t.Fatalf("took a document of %d bytes", len(doc))
		case !bytes.HasPrefix(doc, prefix):
			t.Fatalf("took a document that begins %x", doc[:32])
		case !bytes.Equal(id.Document(), doc):
			t.Fatal("the document is not the one given")
		case id.Address() != Address(sha512.Sum384(doc)):
			t.Fatal("the address is not the document's SHA-384")
		}
		again, err := NewMLDSAIdentity(id.PublicKey())
		if err != nil || !bytes.Equal(again.Document(), doc) {
			t.Fatalf("its key's document is another: %v", err)
		}
	})
}

// ParseMLDSAKey takes only a key file in its one form, the file
// MarshalMLDSAKey writes for the key it gives, with nothing after it. A
// refusal is errKeyFile, with no key beside it.
func FuzzParseMLDSAKey(f *testing.F) {
	seeds(f, "mldsa/*/key.pem", "mldsa/key/*.pem")
	f.Fuzz(func(t *testing.T, file []byte) {
		key, err := ParseMLDSAKey(file)
		if err != nil {
			if key != nil {
				t.Fatal("refused, with a key beside it")
			}
			if !errors.Is(err, errKeyFile) {
				t.Fatalf("refused as %v", err)
			}
			return
		}
		written, err := MarshalMLDSAKey(key)
		if err != nil {
			t.Fatal(err)
		}
		block, rest := pem.Decode(file)
		want, _ := pem.Decode(written)
		if !bytes.Equal(block.Bytes, want.Bytes) || len(rest) != 0 {
			t.Fatalf("took a file that is not its key's, %q", file)
		}
	})
}
