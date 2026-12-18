package client

import (
	"bytes"
	"crypto/mldsa"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/dromas-dev/dromas-client/protocol"
)

// Where the identity's private key comes from, when a signature needs it
// (sign.Identity): its key file, an ML-DSA-87 key as its seed alone, the
// PKCS #8 PEM file protocol.ParseKey reads, mode 0600. A mailbox whose
// identity signs what it says reads that file as it is: no agent and no
// passphrase stand between it and a signature its owner did not watch.
//
// An identity kept apart from a mailbox under certificates (dromas init
// --offline, dromas cert switch) signs only what its owner runs by hand: a
// certificate, a revocation. Its owner may wrap its key file with a
// passphrase, as "age -p" does (scrypt, C2SP age), and the file is then
// unwrapped at the signature that needs it, by a passphrase asked for then
// (Options.Passphrase). A command lets go of the key when it ends (locked),
// but under Options.KeepIdentity.

// IdentityLocked is the code of an [IdentityLockedError].
const IdentityLocked = "identity_locked"

// ErrNoPassphrase is what Options.Passphrase returns where it has no passphrase
// to give: there is no terminal, or prompting is off.
var ErrNoPassphrase = errors.New("no passphrase was given")

// IdentityLockedError is a signature the identity's key was needed for, where
// its key file is not there, or is wrapped with a passphrase that was not
// given. Nothing was signed.
type IdentityLockedError struct {
	// File is the identity key file.
	File string
	// Reason is why, in this client's words.
	Reason string
}

func (e *IdentityLockedError) Error() string {
	return fmt.Sprintf("the identity's key is locked: %s. A key file wrapped by age -p is unwrapped at a terminal", e.Reason)
}

// Code is the error's code, IdentityLocked.
func (e *IdentityLockedError) Code() string { return IdentityLocked }

// unlocking is where a mailbox has its identity's private key from.
type unlocking struct {
	passphrase func(file string) ([]byte, error)
	keep       bool
}

// ageHeader and ageArmor begin a file age writes: in its binary form, and in
// its armored form (C2SP age).
const (
	ageHeader = "age-encryption.org/v1\n"
	ageArmor  = armor.Header
)

// wrapped reports whether a key file's bytes are a file age wrote, which a
// passphrase unwraps, and not the key file itself.
func wrapped(file []byte) bool {
	return bytes.HasPrefix(file, []byte(ageHeader)) || bytes.HasPrefix(bytes.TrimLeft(file, " \t\r\n"), []byte(ageArmor))
}

// readPublicKey reads a public key file as "openssl pkey -pubout" writes
// one beside a key: one PEM "PUBLIC KEY" block, the key's
// SubjectPublicKeyInfo, of an ML-DSA-87 key.
func readPublicKey(file string) (*mldsa.PublicKey, error) {
	raw, err := os.ReadFile(file) //nolint:gosec // a public key file of the mailbox's own
	if err != nil {
		return nil, err
	}
	pub, err := protocol.ParsePublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return pub, nil
}

// identityPublicKey reads the identity's public key: derived from its key
// file's seed, or, where that file is wrapped by a passphrase, or there is no
// file because the identity is kept elsewhere, from identity.pub.
func (b *Mailbox) identityPublicKey() (*mldsa.PublicKey, error) {
	file := b.path("identity")
	raw, err := os.ReadFile(file) //nolint:gosec // the mailbox's own identity key
	if errors.Is(err, fs.ErrNotExist) {
		if pub, perr := readPublicKey(b.path("identity.pub")); perr == nil {
			return pub, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("no mailbox here: %w", err)
	}
	if err := checkKeyFile(file); err != nil {
		return nil, err
	}
	if wrapped(raw) {
		pub, perr := readPublicKey(b.path("identity.pub"))
		if perr != nil {
			return nil, fmt.Errorf("the identity key file is wrapped by a passphrase, and holds no public key in the clear: %s is needed beside it: %w", b.path("identity.pub"), perr)
		}
		return pub, nil
	}
	key, err := protocol.ParseKey(raw)
	if err != nil {
		return nil, fmt.Errorf("the identity key file %s: %w", file, err)
	}
	return key.PublicKey(), nil
}

// unlockIdentity has the identity's private key, for sign.Identity at its
// first signature: the key file, unwrapped by a passphrase where age -p wrapped
// it. It runs under the command's lock, at the signature that needs the key,
// so a person at the prompt holds the lock, and another command of the
// mailbox waits for it as it waits for any command. A wrapped key file signs
// only for a mailbox under certificates, whose identity is kept apart: one
// whose identity signs what it says reads its key file as it is.
func (b *Mailbox) unlockIdentity() (*mldsa.PrivateKey, error) {
	file := b.path("identity")
	raw, err := os.ReadFile(file) //nolint:gosec // the mailbox's own identity key
	if errors.Is(err, fs.ErrNotExist) {
		return nil, &IdentityLockedError{File: file, Reason: fmt.Sprintf("there is no key file at %s", file)}
	}
	if err != nil {
		return nil, err
	}
	return parseKeyFile(file, raw, b.unwrapIdentity)
}

// parseKeyFile reads the identity key file raw, read from file: held to the
// access a key file keeps (checkKeyFile), unwrapped by unwrap where age -p
// wrapped it, and parsed as its seed alone.
func parseKeyFile(file string, raw []byte, unwrap func(file string, raw []byte) ([]byte, error)) (*mldsa.PrivateKey, error) {
	if err := checkKeyFile(file); err != nil {
		return nil, err
	}
	if wrapped(raw) {
		var err error
		if raw, err = unwrap(file, raw); err != nil {
			return nil, err
		}
		defer clear(raw)
	}
	key, err := protocol.ParseKey(raw)
	if err != nil {
		return nil, fmt.Errorf("the identity key file %s: %w", file, err)
	}
	return key, nil
}

// readIdentityKey reads an identity key file away from any mailbox: held to
// the access a key file keeps (checkKeyFile), and unwrapped by a passphrase
// where age -p wrapped it.
func readIdentityKey(file string, passphrase func(string) ([]byte, error)) (*mldsa.PrivateKey, error) {
	raw, err := os.ReadFile(file) //nolint:gosec // the key file its owner named
	if err != nil {
		return nil, fmt.Errorf("the identity key file: %w", err)
	}
	return parseKeyFile(file, raw, func(file string, raw []byte) ([]byte, error) { return unwrapKey(file, raw, passphrase) })
}

// maxKeyFile is the most bytes of a key file unwrapKey reads out of the
// file age wrapped it in: a key file is a few hundred bytes.
const maxKeyFile = 16 << 10

// unwrapIdentity reads the key file age -p wrapped, raw, by a passphrase
// Options.Passphrase gives (age's scrypt recipient, C2SP age).
func (b *Mailbox) unwrapIdentity(file string, raw []byte) ([]byte, error) {
	certified, err := b.certified()
	if err != nil {
		return nil, err
	}
	if !certified {
		return nil, refuse("the identity key file %s is wrapped by a passphrase, and this mailbox's identity signs what it says, which no passphrase may stand in front of: age -d writes the key file back as it was, or dromas cert switch, run with the key file as it was, moves the mailbox to certificates, under which a wrapped identity certifies each working key", file)
	}
	return unwrapKey(file, raw, b.unlock.passphrase)
}

// unwrapKey reads the key file age -p wrapped, raw, read from file, by a
// passphrase that passphrase gives (age's scrypt recipient, C2SP age): an
// [IdentityLockedError] where passphrase is nil or gives none.
func unwrapKey(file string, raw []byte, passphrase func(file string) ([]byte, error)) ([]byte, error) {
	if passphrase == nil {
		return nil, &IdentityLockedError{File: file, Reason: fmt.Sprintf("the key file %s is wrapped by a passphrase", file)}
	}
	pass, err := passphrase(file)
	if errors.Is(err, ErrNoPassphrase) {
		return nil, &IdentityLockedError{File: file, Reason: fmt.Sprintf("the key file %s is wrapped by a passphrase: %v", file, err)}
	}
	if err != nil {
		return nil, err
	}
	id, err := age.NewScryptIdentity(string(pass))
	clear(pass)
	if err != nil {
		return nil, &IdentityLockedError{File: file, Reason: fmt.Sprintf("the passphrase given does not unwrap the key file %s", file)}
	}
	var in io.Reader = bytes.NewReader(raw)
	if !bytes.HasPrefix(raw, []byte(ageHeader)) {
		in = armor.NewReader(in)
	}
	r, err := age.Decrypt(in, id)
	if err != nil {
		var wrong *age.NoIdentityMatchError
		if errors.As(err, &wrong) {
			return nil, &IdentityLockedError{File: file, Reason: fmt.Sprintf("the passphrase given does not unwrap the key file %s", file)}
		}
		return nil, fmt.Errorf("the identity key file %s is not a key file age -p wrapped: %w", file, err)
	}
	key, err := io.ReadAll(io.LimitReader(r, maxKeyFile))
	if err != nil {
		return nil, fmt.Errorf("the identity key file %s is not a key file age -p wrapped: %w", file, err)
	}
	if block, _ := pem.Decode(key); block == nil {
		clear(key)
		return nil, fmt.Errorf("the identity key file %s unwraps to no key file", file)
	}
	return key, nil
}

// forgetIdentity lets go of the identity's private key at a command's end.
// Under Options.KeepIdentity it keeps the key for the next command of the
// process.
func (b *Mailbox) forgetIdentity() {
	if b.identity != nil && !b.unlock.keep {
		b.identity.Forget()
	}
}

// identityKey is where the identity's private key is, for Status: nothing is
// unwrapped, and no passphrase asked.
func (b *Mailbox) identityKey() string {
	raw, err := os.ReadFile(b.path("identity")) //nolint:gosec // the mailbox's own identity key
	switch {
	case err != nil:
		return KeyNone
	case wrapped(raw):
		return KeyPassphrase
	}
	return KeyFile
}
