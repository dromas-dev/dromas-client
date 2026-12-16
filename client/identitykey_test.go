package client_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/dromas-dev/dromas-client/client"
)

// reopen opens the mailbox b's directory again, under opt.
func reopen(t *testing.T, b *client.Mailbox, opt client.Options) *client.Mailbox {
	t.Helper()
	o, err := client.Open(b.Path(), opt)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return o
}

// encryptAs wraps the mailbox's identity key file with passphrase, as age -p
// does, armored where armored is set, in the file itself, so that its
// permissions stay. The work factor is age's least, for a test's time.
func encryptAs(t *testing.T, b *client.Mailbox, passphrase string, armored bool) {
	t.Helper()
	raw, err := os.ReadFile(b.Path("identity"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		t.Fatal(err)
	}
	r.SetWorkFactor(10)
	var out bytes.Buffer
	var w interface {
		Write([]byte) (int, error)
		Close() error
	} = nopCloser{&out}
	if armored {
		w = armor.NewWriter(&out)
	}
	enc, err := age.Encrypt(w, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := enc.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(b.Path("identity"), os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(out.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// encrypt wraps the identity key file as age -p does, in age's binary form.
func encrypt(t *testing.T, b *client.Mailbox, passphrase string) {
	t.Helper()
	encryptAs(t, b, passphrase, false)
}

type nopCloser struct{ *bytes.Buffer }

func (nopCloser) Close() error { return nil }

// Without its key file, a mailbox signs nothing its identity signs, and says
// why in its own code, identity_locked; status says the key is nowhere, and
// needs a look only once a renewal is due.
func TestAMailboxWithNoKeyItCanHaveIsLocked(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.mailbox()
	before, err := b.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(b.Path("identity")); err != nil {
		t.Fatal(err)
	}
	o := reopen(t, b, e.opts())
	_, err = o.Rekey(t.Context())
	var locked *client.IdentityLockedError
	if !errors.As(err, &locked) || locked.Code() != client.IdentityLocked {
		t.Errorf("a renewal: %v", err)
	}
	st, err := o.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if st.IdentityKey != client.KeyNone || st.PrekeySerial != before.PrekeySerial || len(st.Attention) != 0 {
		t.Errorf("status after a locked renewal: %+v", st)
	}
	e.clock.Add(25 * time.Hour)
	st, err = reopen(t, b, e.opts()).Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Attention) != 1 || !strings.Contains(st.Attention[0], "due for renewal") {
		t.Errorf("status of a locked mailbox due for renewal: %q", st.Attention)
	}
}

// An identity key file kept apart, which age -p wrapped, in either of age's
// forms, is unwrapped by Options.Passphrase at the first signature by the
// identity a command needs, once for that command, and again for the next
// command, but under KeepIdentity; with no passphrase given, or a wrong one,
// it is locked. Only a mailbox under certificates reads one.
func TestAWrappedKeyFileIsUnwrappedForEachCommand(t *testing.T) {
	t.Parallel()
	for _, armored := range []bool{false, true} {
		e := newWorkEnv(t)
		b := e.mailbox()
		encryptAs(t, b, "correct horse", armored)
		asked := 0
		opt := e.opts()
		opt.Passphrase = func(file string) ([]byte, error) {
			asked++
			if file != b.Path("identity") {
				t.Errorf("asked for the passphrase of %s", file)
			}
			return []byte("correct horse"), nil
		}
		o := reopen(t, b, opt)
		if st, err := o.Status(t.Context()); err != nil || st.IdentityKey != client.KeyPassphrase || asked != 0 {
			t.Fatalf("status asked %d times: %v, %+v", asked, err, st)
		}
		for range 2 {
			if _, err := o.Revocation(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if asked != 2 {
			t.Errorf("armored %v: two revocations asked for the passphrase %d times, not once each", armored, asked)
		}
		asked = 0
		opt.KeepIdentity = true
		o = reopen(t, b, opt)
		for range 2 {
			if _, err := o.Revocation(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if asked != 1 {
			t.Errorf("armored %v: two revocations that keep the identity asked %d times, not once", armored, asked)
		}
		for name, give := range map[string]func(string) ([]byte, error){
			"nothing asked": nil,
			"none given":    func(string) ([]byte, error) { return nil, client.ErrNoPassphrase },
			"a wrong one":   func(string) ([]byte, error) { return []byte("battery staple"), nil },
		} {
			opt := e.opts()
			opt.Passphrase = give
			_, err := reopen(t, b, opt).Revocation(t.Context())
			var locked *client.IdentityLockedError
			if !errors.As(err, &locked) {
				t.Errorf("armored %v, %s: a revocation: %v", armored, name, err)
			}
		}
	}
}

// A mailbox whose identity signs what it says reads its identity key file as
// it is: one age -p wrapped is refused, with its fix, and no passphrase is
// asked (PROTOCOL.md §12.1; no passphrase stands between an online key and a
// signature).
func TestAWrappedKeyFileSignsNothingForAMailboxItsIdentitySigns(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.mailbox()
	encrypt(t, b, "correct horse")
	asked := 0
	opt := e.opts()
	opt.Passphrase = func(string) ([]byte, error) { asked++; return []byte("correct horse"), nil }
	_, err := reopen(t, b, opt).Rekey(t.Context())
	var refused *client.RefusedError
	if !errors.As(err, &refused) || !strings.Contains(err.Error(), "age -d") || asked != 0 {
		t.Errorf("a renewal by an identity whose key file is wrapped: asked %d times, %v", asked, err)
	}
}

// A mailbox under a certificate whose identity's key is locked renews under
// the certificate it holds, at each Receive that is due, with no new working
// key (PROTOCOL.md §12.7), and goes on polling under it once the prekey made
// with that certificate is deleted; once it has the key again, its next
// renewal is under a new certificate.
func TestALockedIdentityRenewsUnderTheCertificateItHolds(t *testing.T) {
	t.Parallel()
	e := newWorkEnv(t)
	b := e.mailbox()
	encrypt(t, b, "correct horse")
	first := numberOf(t, b)
	opt := e.opts()
	opt.Passphrase = func(string) ([]byte, error) { return nil, client.ErrNoPassphrase }
	last := first
	for i := range 3 {
		e.clock.Add(8 * 24 * time.Hour)
		m := reopen(t, b, opt)
		res, err := m.Receive(t.Context())
		if err != nil || res.RenewErr != nil || numberOf(t, b) == last {
			t.Fatalf("receive %d with the key locked: %v; its renewal: %v; serial %d, %d before", i+1, err, res.RenewErr, numberOf(t, b), last)
		}
		last = numberOf(t, b)
		st, err := m.Status(t.Context())
		if err != nil || st.CertificateSerial != first || st.PrekeySerial != last {
			t.Fatalf("status after renewal %d: %v; certificate %d, prekey %d; want certificate %d, prekey %d", i+1, err, st.CertificateSerial, st.PrekeySerial, first, last)
		}
	}
	if _, err := os.Stat(b.Path("prekeys", strconv.FormatUint(first, 10)+".agekey")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("prekey %d is kept 24 days on: the test reaches no deletion", first)
	}
	opt.Passphrase = func(string) ([]byte, error) { return []byte("correct horse"), nil }
	e.clock.Add(8 * 24 * time.Hour)
	m := reopen(t, b, opt)
	if res, err := m.Receive(t.Context()); err != nil || res.RenewErr != nil {
		t.Fatalf("receive with the key: %v; its renewal: %v", err, res.RenewErr)
	}
	if st, err := m.Status(t.Context()); err != nil || st.CertificateSerial == first || st.CertificateSerial != st.PrekeySerial {
		t.Errorf("status after a renewal with the key: %v; certificate %d, prekey %d", err, st.CertificateSerial, st.PrekeySerial)
	}
}

// A renewal that failed as identity_locked failed at no server, so it is not
// held for an hour as other failures are (renewNow): the next Receive, with
// the key, renews at once. The mailbox signs its passes under its
// certificate, and the one it holds began less than an hour ago, so it signs
// no renewal without the identity (heldWorker); a prekey lifetime set below
// the current prekey's makes the renewal due.
func TestARenewalTheKeyWasLockedForIsTriedAtTheNextReceive(t *testing.T) {
	t.Parallel()
	e := newWorkEnv(t)
	b, _, raw := keptElsewhere(t, e)
	first := numberOf(t, b)
	opt := e.opts()
	opt.PrekeyLifetime = client.MinPrekeyLifetime
	e.clock.Add(-30 * time.Minute)
	res, err := reopen(t, b, opt).Receive(t.Context())
	var locked *client.IdentityLockedError
	if err != nil || !errors.As(res.RenewErr, &locked) {
		t.Fatalf("receive with the identity elsewhere: %v; its renewal: %v; want identity_locked", err, res.RenewErr)
	}
	if err := os.WriteFile(b.Path("identity"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = reopen(t, b, opt).Receive(t.Context())
	if err != nil || res.RenewErr != nil || res.Renewed == nil || numberOf(t, b) == first {
		t.Fatalf("receive with the identity back, at once: %v; its renewal: %+v, %v", err, res.Renewed, res.RenewErr)
	}
}

// init takes an identity.pub it cannot read for an identity it cannot read,
// never for no identity: a link to nothing (a volume not mounted), an empty
// file and one it may not read are refused, and init writes no key and leaves
// identity.pub as it was.
func TestInitRefusesAnIdentityPubItCannotRead(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for name, plant := range map[string]func(pub string) error{
		"a link to nothing": func(pub string) error {
			return os.Symlink(filepath.Join(filepath.Dir(pub), "unmounted", "identity.pub"), pub)
		},
		"an empty file": func(pub string) error { return os.WriteFile(pub, nil, 0o600) },
		"a file it may not read": func(pub string) error {
			if runtime.GOOS == "windows" || os.Geteuid() == 0 {
				return errSkip
			}
			return os.WriteFile(pub, []byte("-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n"), 0o200)
		},
	} {
		dir := t.TempDir()
		pub := filepath.Join(dir, "identity.pub")
		if err := plant(pub); errors.Is(err, errSkip) {
			continue
		} else if err != nil {
			t.Logf("%s: not made here: %v", name, err)
			continue
		}
		before, err := os.Lstat(pub)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Init(t.Context(), dir, e.opts()); err == nil {
			t.Errorf("%s: init made a mailbox", name)
		}
		if _, err := os.Lstat(filepath.Join(dir, "identity")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: init wrote a key: %v", name, err)
		}
		if after, err := os.Lstat(pub); err != nil || after.Mode() != before.Mode() || after.Size() != before.Size() {
			t.Errorf("%s: identity.pub after init: %v, %v", name, after, err)
		}
	}
}

// A renewal that a ^C at the passphrase's prompt cut short is held to no hour:
// the next Receive, a minute later, asks again and renews (#803 item 5).
func TestARenewalInterruptedAtThePromptIsNotHeld(t *testing.T) {
	e := newWorkEnv(t)
	b := e.mailbox()
	encrypt(t, b, "correct horse")
	before := numberOf(t, b)
	e.clock.Add(25 * time.Hour)
	opt := e.opts()
	ctx, interrupt := context.WithCancel(t.Context())
	opt.Passphrase = func(string) ([]byte, error) { interrupt(); return nil, ctx.Err() }
	_, _ = reopen(t, b, opt).Receive(ctx)
	e.clock.Add(time.Minute)
	asked := 0
	opt.Passphrase = func(string) ([]byte, error) { asked++; return []byte("correct horse"), nil }
	res, err := reopen(t, b, opt).Receive(t.Context())
	if err != nil || asked == 0 || res.RenewErr != nil || numberOf(t, b) == before {
		t.Errorf("the Receive after an interrupted renewal: asked %d, renewal %v, %v", asked, res.RenewErr, err)
	}
}

// errSkip is a case a system cannot make.
var errSkip = errors.New("not on this system")

// The identity's public key is the key file's where one exists, derived from
// its seed, and identity.pub's otherwise: an identity.pub that names another
// key changes nothing beside a key file.
func TestTheIdentitysPublicKeyIsTheKeyFilesWhereOneExists(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, other := e.mailbox(), e.mailbox()
	pub, err := os.ReadFile(other.Path("identity.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.Path("identity.pub"), pub, 0o600); err != nil {
		t.Fatal(err)
	}
	o := reopen(t, b, e.opts())
	if o.Address() != b.Address() {
		t.Fatalf("the mailbox's address is %s, not its key file's %s", o.Address(), b.Address())
	}
	if _, err := o.Rekey(t.Context()); err != nil {
		t.Errorf("a renewal beside an identity.pub of another key: %v", err)
	}
}

// A key file that is not the identity's own, beside the identity document it
// signs for, signs nothing: the public key derived from its seed is held to
// the document at every load (PROTOCOL.md §12.1).
func TestAKeyFileOfAnotherKeySignsNothing(t *testing.T) {
	t.Parallel()
	e := newWorkEnv(t)
	b, other := e.mailbox(), e.mailbox()
	encrypt(t, b, "correct horse")
	raw, err := os.ReadFile(other.Path("identity"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := age.NewScryptRecipient("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	r.SetWorkFactor(10)
	var out bytes.Buffer
	w, err := age.Encrypt(&out, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.Path("identity"), out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	opt := e.opts()
	opt.Passphrase = func(string) ([]byte, error) { return []byte("correct horse"), nil }
	if _, err := reopen(t, b, opt).Revocation(t.Context()); err == nil {
		t.Error("another identity's key signed this mailbox's revocation")
	}
}

// Init beside an identity that is a link to nothing, as on a volume not
// mounted, makes no new identity: it runs as the mailbox identity.pub names,
// and fails as identity_locked at the first signature, the link left as it
// was (#803 item 8).
func TestInitBesideAnIdentityThatIsALinkToNothingMakesNoNewIdentity(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	made := e.mailbox()
	pub, err := os.ReadFile(made.Path("identity.pub"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "identity.pub"), pub, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "identity")
	if err := os.Symlink(filepath.Join(dir, "unmounted", "identity"), link); err != nil {
		t.Skipf("a link to nothing: not made here: %v", err) // Windows without the right to make a symlink
	}
	_, err = client.Init(t.Context(), dir, e.opts())
	var locked *client.IdentityLockedError
	if !errors.As(err, &locked) {
		t.Errorf("init: %v", err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link was replaced: %v", err)
	}
}
