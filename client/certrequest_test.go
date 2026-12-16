package client_test

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dromas-dev/dromas-client/client"
	"github.com/dromas-dev/dromas-client/internal/forge"
	"github.com/dromas-dev/dromas-client/protocol"
)

// keptElsewhere is a mailbox under a certificate whose identity is kept
// elsewhere: its identity key file is moved to its holder, who signs with
// the key returned, and whose file holds raw.
func keptElsewhere(t *testing.T, e *env) (b *client.Mailbox, holder forge.Signer, raw []byte) {
	t.Helper()
	b = e.mailbox()
	holder = identityKey(t, b)
	raw, err := os.ReadFile(b.Path("identity"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(b.Path("identity")); err != nil {
		t.Fatal(err)
	}
	if b, err = client.Open(b.Dir(), e.opts()); err != nil {
		t.Fatal(err)
	}
	return b, holder, raw
}

// certify is the holder's signature over the certificate statement of request
// r, as openssl pkeyutl -sign writes it.
func certify(t *testing.T, holder forge.Signer, r *client.CertificateRequest) []byte {
	t.Helper()
	return holder.Signature(t, r.Certificate)
}

// requestSerial is the serial of the certificate request r asks for: line 3
// of its statement.
func requestSerial(t *testing.T, r *client.CertificateRequest) uint64 {
	t.Helper()
	lines := strings.Split(string(r.Certificate), "\n")
	if len(lines) != 7 {
		t.Fatalf("the request's certificate is not six lines: %q", r.Certificate)
	}
	n, err := strconv.ParseUint(lines[2], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// signsUnder is the serial of the certificate a mailbox signs under, as
// its status says.
func signsUnder(t *testing.T, b *client.Mailbox) uint64 {
	t.Helper()
	st, err := b.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return st.CertificateSerial
}

// A mailbox whose identity is kept elsewhere renews under the certificate it
// holds, asks its holder for the next one, and renews under the one the
// holder gives (PROTOCOL.md §12.7): its messages verify under it, the working
// keys below it go, and so does the request.
func TestAMailboxWhoseIdentityIsKeptElsewhereRenewsUnderEachCertificateItsHolderGives(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	e := newWorkEnv(t)
	a := e.mailbox()
	b, holder, _ := keptElsewhere(t, e)
	first := numberOf(t, b)
	e.clock.Add(8 * 24 * time.Hour)
	if res := receive(t, b); res.RenewErr != nil || signsUnder(t, b) != first || numberOf(t, b) == first {
		t.Fatalf("the renewal without the identity: %v; certificate %d, prekey %d", res.RenewErr, signsUnder(t, b), numberOf(t, b))
	}
	r, err := b.RequestCertificate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	serial := requestSerial(t, r)
	if r.Address != b.Address() || r.LowestSerial <= first || serial != protocol.SerialAt(e.clock.Now(), r.LowestSerial-1) || r.Lifetime <= 0 || r.Command != "openssl pkeyutl -sign -rawin -inkey identity -in request.cert -out request.cert.sig" {
		t.Fatalf("the request: %+v", r)
	}
	p, err := b.InstallCertificate(ctx, certify(t, holder, r))
	if err != nil || p == nil || p.Rank != serial {
		t.Fatalf("install: %v; prekey %+v", err, p)
	}
	if got := signsUnder(t, b); got != serial {
		t.Fatalf("signs under certificate %d after the install, want %d", got, serial)
	}
	for _, name := range []string{"request", "request.pub", "request.cert", strconv.FormatUint(first, 10) + ".cert"} {
		if _, err := os.Stat(b.Path("work", name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is kept after the install: %v", name, err)
		}
	}
	receive(t, a)
	send(t, b, a, "under the holder's certificate")
	if res := receive(t, a); len(res.Delivered) != 1 || bodyOf(t, res.Delivered[0]) != "under the holder's certificate" {
		t.Fatalf("the reader: %+v", res)
	}
	e.clock.Add(8 * 24 * time.Hour)
	if res := receive(t, b); res.RenewErr != nil || signsUnder(t, b) != serial {
		t.Fatalf("the renewal after the install: %v; certificate %d", res.RenewErr, signsUnder(t, b))
	}
}

// The command a request prints is the openssl command that signs its
// certificate: run where the identity is, with OpenSSL 3.5 or later, its
// signature installs.
func TestTheRequestsCommandMakesTheCertificateTheMailboxInstalls(t *testing.T) {
	t.Parallel()
	forge.OpenSSL(t)
	e := newWorkEnv(t)
	b, _, raw := keptElsewhere(t, e)
	r, err := b.RequestCertificate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "identity"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "request.cert"), r.Certificate, 0o600); err != nil {
		t.Fatal(err)
	}
	args := strings.Fields(r.Command)
	cmd := exec.Command(args[0], args[1:]...) //nolint:gosec // the command the request printed
	cmd.Dir = dir
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s: %v: %s", r.Command, err, errb.String())
	}
	sig, err := os.ReadFile(filepath.Join(dir, "request.cert.sig"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.InstallCertificate(t.Context(), sig); err != nil {
		t.Fatalf("install of what %s wrote: %v", r.Command, err)
	}
	if got := signsUnder(t, b); got < r.LowestSerial {
		t.Fatalf("signs under certificate %d, below the request's lowest serial %d", got, r.LowestSerial)
	}
}

// A signature the holder gives is installed only where it makes a certificate
// that meets the request it is for (PROTOCOL.md §12.7 step 3) and can be used
// now (§12.4); a refused one leaves the mailbox under the certificate it held,
// with nothing kept.
func TestACertificateFromItsHolderIsRefusedUnlessItMeetsTheRequest(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		make func(t *testing.T, e *env, b *client.Mailbox, holder forge.Signer, r *client.CertificateRequest) []byte
		want string
	}{
		{"for another request", func(t *testing.T, e *env, b *client.Mailbox, holder forge.Signer, r *client.CertificateRequest) []byte {
			sig := certify(t, holder, r)
			if _, err := b.RequestCertificate(t.Context()); err != nil {
				t.Fatal(err)
			}
			return sig
		}, "not the identity's"},
		{"after the clock went back", func(t *testing.T, e *env, _ *client.Mailbox, holder forge.Signer, r *client.CertificateRequest) []byte {
			e.clock.Add(-2 * protocol.MaxSkew)
			return certify(t, holder, r)
		}, "has not begun"},
		{"ended", func(t *testing.T, e *env, _ *client.Mailbox, holder forge.Signer, r *client.CertificateRequest) []byte {
			e.clock.Add(time.Duration(r.Lifetime) * time.Second)
			return certify(t, holder, r)
		}, "ended"},
		{"by another identity", func(t *testing.T, e *env, _ *client.Mailbox, _ forge.Signer, r *client.CertificateRequest) []byte {
			return certify(t, identityKey(t, e.mailbox()), r)
		}, "not the identity's"},
		{"after a revocation made since the request", func(t *testing.T, e *env, b *client.Mailbox, holder forge.Signer, r *client.CertificateRequest) []byte {
			rc, err := protocol.NewRevokedCertificates(b.Address(), r.LowestSerial-1)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := protocol.SignRevokedCertificates(holder.Key, rc)
			if err != nil {
				t.Fatal(err)
			}
			rec := &protocol.Revocations{Identity: b.Identity().Document(), RevokedCertificates: rc.Statement(), RevokedCertificatesSignature: sig}
			if _, _, err := b.KeepRevocation(t.Context(), rec); err != nil {
				t.Fatal(err)
			}
			return certify(t, holder, r)
		}, "above those the request knew of"},
		{"not a signature", func(*testing.T, *env, *client.Mailbox, forge.Signer, *client.CertificateRequest) []byte {
			return []byte("ssh-ed25519 AAAA\n")
		}, "no signature"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newWorkEnv(t)
			b, holder, _ := keptElsewhere(t, e)
			before := numberOf(t, b)
			r, err := b.RequestCertificate(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			sig := c.make(t, e, b, holder, r)
			p, err := b.InstallCertificate(t.Context(), sig)
			if p != nil || err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("install: %v; prekey %+v; want a refusal saying %q", err, p, c.want)
			}
			if got := numberOf(t, b); got != before {
				t.Errorf("published prekey %d after a refused install, %d before", got, before)
			}
			kept, err := filepath.Glob(b.Path("work", "*[0-9].cert"))
			if err != nil || len(kept) != 1 {
				t.Errorf("certificates kept after a refused install: %v %v", kept, err)
			}
		})
	}
}

// A mailbox whose identity signs asks for no certificate: it moves to
// certificates through dromas cert switch, with its identity.
func TestAMailboxWhoseIdentitySignsAsksForNoCertificate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.mailbox()
	if r, err := b.RequestCertificate(t.Context()); r != nil || err == nil || !strings.Contains(err.Error(), "cert switch") {
		t.Fatalf("a request on a mailbox whose identity signs: %+v, %v", r, err)
	}
	if _, err := os.Stat(b.Path("work", "request")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused request made a working key: %v", err)
	}
}

// A mailbox whose identity is kept elsewhere signs no message once its
// certificate has protocol.TTL or less left, and renews nothing once it has
// ended, as identity_locked, each said by status with what to do; a
// certificate from its holder then brings it back.
func TestACertificateThatEndsWithItsIdentityElsewhereIsSaidAndMended(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	e := newWorkEnv(t)
	a := e.mailbox()
	b, holder, _ := keptElsewhere(t, e)
	st, err := b.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	until, err := protocol.ParseTime(st.CertificateSignsMessagesUntil)
	if err != nil {
		t.Fatalf("certificate_signs_messages_until %q: %v", st.CertificateSignsMessagesUntil, err)
	}
	end, err := protocol.ParseTime(st.CertificateNotAfter)
	if err != nil || !until.Equal(end.Add(-protocol.TTL)) {
		t.Fatalf("signs messages until %s, ends %s: %v", until, end, err)
	}
	for e.clock.Now().Add(8 * 24 * time.Hour).Before(until) {
		e.clock.Add(8 * 24 * time.Hour)
		if res := receive(t, b); res.RenewErr != nil {
			t.Fatalf("a renewal before the certificate's end: %v", res.RenewErr)
		}
	}
	e.clock.Add(until.Add(time.Hour).Sub(e.clock.Now()))
	if _, err := b.Send(ctx, a.Address(), "too late"); err == nil {
		t.Errorf("a send under a certificate with %s left was signed", end.Sub(e.clock.Now()))
	}
	saysRequest := func(when string) {
		t.Helper()
		st, err := b.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range st.Attention {
			if strings.Contains(s, "dromas cert request") {
				return
			}
		}
		t.Errorf("status %s: %q", when, st.Attention)
	}
	saysRequest("with too little left to sign messages")
	e.clock.Add(end.Add(time.Hour).Sub(e.clock.Now()))
	saysRequest("once the certificate has ended")
	_, err = b.Rekey(ctx)
	var locked *client.IdentityLockedError
	if !errors.As(err, &locked) || !strings.Contains(err.Error(), "dromas cert request") {
		t.Fatalf("a renewal once the certificate has ended: %v", err)
	}
	r, err := b.RequestCertificate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.InstallCertificate(ctx, certify(t, holder, r)); err != nil {
		t.Fatalf("install once the certificate has ended: %v", err)
	}
	receive(t, a)
	send(t, b, a, "mended")
	if res := receive(t, a); len(res.Delivered) != 1 || bodyOf(t, res.Delivered[0]) != "mended" {
		t.Fatalf("the reader after the install: %+v", res)
	}
}

// A certificate request killed at each of its steps: run again, it makes a
// request whose certificate installs, and the mailbox is whole.
func TestACertificateRequestKilledAtEachStepIsMadeAgain(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("long: -short skips it; scripts/check.sh full and CI run it")
	}
	for _, step := range []string{"request key made", "request recorded"} {
		t.Run(step, func(t *testing.T) {
			e := newWorkEnv(t)
			a := e.mailbox()
			b, holder, _ := keptElsewhere(t, e)
			crash(t, e, b, "cert request", step, protocol.Address{})
			x, err := client.Open(b.Dir(), e.opts())
			if err != nil {
				t.Fatal(err)
			}
			r, err := x.RequestCertificate(t.Context())
			if err != nil {
				t.Fatalf("the request again after a crash at %s: %v", step, err)
			}
			serial := requestSerial(t, r)
			if _, err := x.InstallCertificate(t.Context(), certify(t, holder, r)); err != nil || signsUnder(t, x) != serial {
				t.Fatalf("install after a crash at %s: %v; under %d", step, err, signsUnder(t, x))
			}
			whole(t, e, x, a)
		})
	}
}

// An install killed at each of its steps, its renewal's among them: run
// again, it renews under the certificate, and the mailbox is whole.
func TestACertificateInstallKilledAtEachStepFinishesWhenRunAgain(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("long: -short skips it; scripts/check.sh full and CI run it")
	}
	for _, step := range append([]string{"certificate installed"}, renewalSteps(true)...) {
		t.Run(step, func(t *testing.T) {
			e := newWorkEnv(t)
			a := e.mailbox()
			b, holder, _ := keptElsewhere(t, e)
			r, err := b.RequestCertificate(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			serial := requestSerial(t, r)
			line := certify(t, holder, r)
			file := filepath.Join(t.TempDir(), "request.cert.sig")
			if err := os.WriteFile(file, line, 0o600); err != nil {
				t.Fatal(err)
			}
			crashTo(t, e, b.Dir(), "cert install", step, file)
			x, err := client.Open(b.Dir(), e.opts())
			if err != nil {
				t.Fatal(err)
			}
			e.clock.Add(2 * time.Second)
			if _, err := x.InstallCertificate(t.Context(), line); err != nil || signsUnder(t, x) != serial {
				t.Fatalf("install again after a crash at %s: %v; under %d", step, err, signsUnder(t, x))
			}
			whole(t, e, x, a)
		})
	}
}

// A held certificate signs a renewal only from an hour after it began
// (PROTOCOL.md §12.4): with the clock set back past that, a renewal without
// the identity fails as identity_locked.
func TestAHeldCertificateBegunLessThanAnHourAgoSignsNoRenewal(t *testing.T) {
	t.Parallel()
	e := newWorkEnv(t)
	b, _, _ := keptElsewhere(t, e)
	e.clock.Add(-30 * time.Minute)
	_, err := b.Rekey(t.Context())
	var locked *client.IdentityLockedError
	if !errors.As(err, &locked) {
		t.Fatalf("a renewal under a certificate begun 30 minutes before the clock: %v", err)
	}
}

// A renewal abandoned after a certificate request leaves the request's
// certificate to install: the next renewal's cleanup of the number it took
// keeps the certificate where the two share a number (installedAt).
func TestARenewalAbandonedAtTheCertificatesSerialLeavesTheCertificate(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("long: -short skips it; scripts/check.sh full and CI run it")
	}
	e := newWorkEnv(t)
	b, holder, _ := keptElsewhere(t, e)
	r, err := b.RequestCertificate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	crash(t, e, b, "rekey", "renewal begun", protocol.Address{})
	x, err := client.Open(b.Dir(), e.opts())
	if err != nil {
		t.Fatal(err)
	}
	raw, ok := x.Record(t, "renewal")
	if !ok {
		t.Fatal("the crashed renewal recorded no number")
	}
	n, err := strconv.ParseUint(string(raw), 10, 64)
	if err != nil || n < r.LowestSerial {
		t.Fatalf("the crashed renewal's number %q, below the request's lowest %d: %v", raw, r.LowestSerial, err)
	}
	if _, err := x.InstallCertificate(t.Context(), certify(t, holder, r)); err != nil || signsUnder(t, x) != requestSerial(t, r) {
		t.Fatalf("install after a renewal abandoned at %d: %v; under %d", n, err, signsUnder(t, x))
	}
}

// A renewal under a held certificate that its server refused is sent again as
// it was signed, at its own serial, once the server takes it (PROTOCOL.md
// §12.4, a prekey serial is signed once): its working key is found by its
// certificate's serial.
func TestARenewalUnderAHeldCertificateIsSentAgainAsSigned(t *testing.T) {
	t.Parallel()
	e := newWorkEnv(t)
	b, _, _ := keptElsewhere(t, e)
	first := numberOf(t, b)
	var refused atomic.Bool
	e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.Method == http.MethodPut && r.URL.Path == mailboxPath(b)+"/prekey" && refused.CompareAndSwap(false, true) {
			http.Error(w, "", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
	e.clock.Add(2 * time.Second)
	if _, err := b.Rekey(t.Context()); err == nil {
		t.Fatal("a renewal its server refused went through")
	}
	raw, ok := b.Record(t, "renewal")
	if !ok {
		t.Fatal("the refused renewal left no number")
	}
	e.clock.Add(time.Hour)
	p, err := b.Rekey(t.Context())
	if err != nil || strconv.FormatUint(p.Serial, 10) != string(raw) || p.Rank != first {
		t.Fatalf("the renewal again: %+v, %v; want serial %s under certificate %d", p, err, raw, first)
	}
}

// The working key a certificate is installed with is the one it certifies: a
// request whose key file was replaced after the request installs nothing.
func TestAnInstallKeepsOnlyTheKeyItsCertificateCertifies(t *testing.T) {
	t.Parallel()
	e := newWorkEnv(t)
	b, holder, _ := keptElsewhere(t, e)
	before := numberOf(t, b)
	r, err := b.RequestCertificate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	other, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	file, err := protocol.MarshalKey(other)
	if err != nil {
		t.Fatal(err)
	}
	// Written over the request's own file, which keeps its access as made.
	f, err := os.OpenFile(b.Path("work", "request"), os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(file); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	p, err := b.InstallCertificate(t.Context(), certify(t, holder, r))
	if p != nil || err == nil || !strings.Contains(err.Error(), "is not the key its certificate certifies") {
		t.Fatalf("install with another working key: %v; prekey %+v", err, p)
	}
	if got := numberOf(t, b); got != before {
		t.Errorf("published prekey %d after a refused install, %d before", got, before)
	}
	if kept, err := filepath.Glob(b.Path("work", "*[0-9].cert")); err != nil || len(kept) != 1 {
		t.Errorf("certificates kept after a refused install: %v %v", kept, err)
	}
}
