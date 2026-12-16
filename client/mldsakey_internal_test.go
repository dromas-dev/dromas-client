package client

import (
	"crypto/mldsa"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/dromas-dev/dromas-client/protocol"
)

// An ML-DSA-87 key file the client writes (writeKey) is its owner's alone,
// mode 0600 where a file has a mode, judged a private file (checkPrivateFile),
// and holds the key as protocol.MarshalMLDSAKey writes it, which reads back as
// the same key.
func TestAnMLDSAKeyFileIsItsOwnersAlone(t *testing.T) {
	t.Parallel()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	file, err := protocol.MarshalMLDSAKey(key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "identity")
	if err := writeKey(p, file); err != nil {
		t.Fatal(err)
	}
	if err := checkPrivateFile(p); err != nil {
		t.Error(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("the key file's mode is %#o", fi.Mode().Perm())
	}
	b, err := os.ReadFile(p) //nolint:gosec // written above
	if err != nil {
		t.Fatal(err)
	}
	again, err := protocol.ParseMLDSAKey(b)
	if err != nil {
		t.Fatal(err)
	}
	if !again.Equal(key) {
		t.Error("the key file reads back as another key")
	}
}
