package client_test

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dromas-dev/dromas-client/client"
	"github.com/dromas-dev/dromas-client/internal/fakeserver"
	"github.com/dromas-dev/dromas-client/internal/forge"
	"github.com/dromas-dev/dromas-client/protocol"
)

// A server can list a from beside each message, a member PROTOCOL.md §11.11
// does not give a list, so a reader ignores it, whatever its value (§3.3). A
// message is its signature's, so A's message listed as another mailbox's, as
// what is no address or as no string at all, is delivered as A's, and the
// mailbox the list names is neither pinned nor asked about.
func TestAFromTheServerListsIsNotRead(t *testing.T) {
	t.Parallel()
	for name, listed := range map[string]func(a, c *client.Mailbox) any{
		"another mailbox's address": func(_, c *client.Mailbox) any { return c.Address().String() },
		"a path":                    func(*client.Mailbox, *client.Mailbox) any { return "../../" + strings.Repeat("x", 58) },
		"A's with a line feed":      func(a, _ *client.Mailbox) any { return a.Address().String() + "\n" },
		"a number":                  func(*client.Mailbox, *client.Mailbox) any { return 5 },
		"an object":                 func(a, _ *client.Mailbox) any { return map[string]string{"address": a.Address().String()} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			a, b, c := e.mailbox(), e.mailbox(), e.mailbox()
			send(t, a, b, "from A")
			named := 0
			e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
				if strings.HasPrefix(r.URL.Path, "/v1/"+c.Address().String()) {
					named++
				}
				forge.List(t, w, r, next, func(l *forge.Listed) {
					for i := range l.Messages {
						l.Messages[i].From = listed(a, c)
					}
				})
			})
			res := receive(t, b)
			if len(res.Delivered) != 1 || len(res.Refused) != 0 || res.Delivered[0].Envelope.From != a.Address() || bodyOf(t, res.Delivered[0]) != "from A" {
				t.Fatalf("delivered %+v, refused %+v; want A's message delivered as A's", res.Delivered, res.Refused)
			}
			if e.srv.Count(b.Address()) != 0 || pinnedPeer(b, c.Address()) || named != 0 {
				t.Errorf("left on the server: %d; C pinned: %v; calls that named C: %d", e.srv.Count(b.Address()), pinnedPeer(b, c.Address()), named)
			}
		})
	}
}

// TestAFromTheServerListsDecidesNothing: a from the list names is read for
// nothing a mailbox decides: where a message lands, by whom it allowed or
// blocked, and the replay set's (from, msg_id), which takes its retry as a
// duplicate.
func TestAFromTheServerListsDecidesNothing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("where it lands", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		a, c, d := e.mailbox(), e.mailbox(), e.mailbox()
		b := e.heldMailbox()
		if _, err := b.Allow(ctx, a.Address()); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Block(ctx, c.Address()); err != nil {
			t.Fatal(err)
		}
		// Listed as one b has not allowed, then as one it blocked.
		for _, named := range []*client.Mailbox{d, c} {
			send(t, a, b, "from A")
			e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
				forge.List(t, w, r, next, func(l *forge.Listed) {
					for i := range l.Messages {
						l.Messages[i].From = named.Address().String()
					}
				})
			})
			if res := receive(t, b); len(res.Delivered) != 1 || len(res.Held) != 0 || len(res.Blocked) != 0 {
				t.Errorf("listed as %v: delivered %d, held %d, blocked %d; want A's, which b allowed, in inbox/", named.Address(), len(res.Delivered), len(res.Held), len(res.Blocked))
			}
		}
	})
	t.Run("the replay set", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		a, b, c := e.mailbox(), e.mailbox(), e.mailbox()
		path := "/v1/" + b.Address().String() + "/messages"
		lose := true
		e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			if lose && r.Method == http.MethodPost && r.URL.Path == path {
				next.ServeHTTP(httptest.NewRecorder(), r) // stored, and its answer lost
				http.Error(w, "lost", http.StatusServiceUnavailable)
				return
			}
			forge.List(t, w, r, next, func(l *forge.Listed) {
				for i := range l.Messages {
					l.Messages[i].From = c.Address().String()
				}
			})
		})
		if _, err := a.Send(ctx, b.Address(), "pay invoice 7 once"); err == nil {
			t.Fatal("the first post's answer was not lost")
		}
		if res := receive(t, b); len(res.Delivered) != 1 {
			t.Fatalf("the first copy: delivered %d", len(res.Delivered))
		}
		lose = false
		if _, err := a.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		if res := receive(t, b); len(res.Delivered) != 0 || len(res.Duplicates) != 1 {
			t.Fatalf("the retry: delivered %d, duplicates %d; want a duplicate, delivered once", len(res.Delivered), len(res.Duplicates))
		}
	})
}

// TestForgeries plays the operator, who controls every byte the server sends
// and stores. Each forgery must be refused by the client: never delivered,
// never encrypted to, never pinned. A refused message is kept in refused/ and acked, so
// it leaves the server, and the refusal never blocks the claimed sender.
//
//	a message made in another mailbox's name  O signs an envelope carrying A's identity → refused: not under a certificate of A's identity
//	a second message after the signature      C's signed envelope in the padding        → A's is delivered, and nothing after its signature is read
//	a forged identity on a send               C's identity served as B's                → the send refuses, nothing pinned
//	swapped prekey                            C's valid prekey served as B's            → the send refuses to encrypt
//	an expired prekey                         B's prekey past its not_after             → the send refuses to encrypt
//	rollback of a peer's prekey               B's older prekey served again             → the send refuses (serial went down)
//	a stolen working key, replaced since      a new prekey under B's old certificate    → the send refuses (certificate serial went down)
//	a lower serial, the same certificate      B's working key signs one below           → the send refuses (serial went down)
//	rollback of the mailbox's own prekey      the mailbox's own older prekey served     → rekey refuses (it published a higher one)
//	its own lower, the same certificate       its working key signs one below           → rekey refuses (it published a higher one)
//	replay under a new id                     a delivered ciphertext, stored again      → refused as a replay
//	sent_at older than the TTL                an envelope dated the TTL and 1 s ago     → refused as stale
//	not encrypted to this mailbox             A's message to C, stored in B's mailbox   → refused: it does not decrypt
//	an id that is not the hash                a message listed under another id         → refused; files are named by the hash
func TestForgeries(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("long: -short skips it; scripts/check.sh full and CI run it")
	}
	ctx := context.Background()
	refusedFor := func(t *testing.T, res *client.Result, code, why string) {
		t.Helper()
		if len(res.Delivered) != 0 || len(res.Refused) != 1 || res.Refused[0].Code != code || !strings.Contains(res.Refused[0].Reason, why) {
			t.Fatalf("delivered %d, refused %v; want refused as %s for %q", len(res.Delivered), res.Refused, code, why)
		}
	}
	t.Run("a message made in another mailbox's name", func(t *testing.T) {
		e := newWorkEnv(t)
		a, b, o := e.mailbox(), e.mailbox(), e.mailbox()
		// The forger's own working key and certificate sign an envelope that
		// carries A's identity document and says it is from A. The signature
		// is good. The certificate is the forger's.
		line := e.line(a.Identity().Document(), a.Address(), b.Address(), "from A, says the forger")
		e.seal(b, forge.Sign(t, worker(t, o), line)...)
		refusedFor(t, receive(t, b), protocol.RefusedInvalidSignature, "not signed under a certificate of the sender's identity")
		if pinnedPeer(b, a.Address()) {
			t.Fatal("a sender whose signature did not verify was pinned")
		}
	})

	t.Run("a second message after the signature", func(t *testing.T) {
		e := newEnv(t)
		a, b, c := e.mailbox(), e.mailbox(), e.mailbox()
		genuine := e.line(a.Identity().Document(), a.Address(), b.Address(), "real, from A")
		hidden := e.line(c.Identity().Document(), c.Address(), b.Address(), "hidden, from C")
		id := e.seal(b, slices.Concat(forge.Sign(t, worker(t, a), genuine), forge.Sign(t, worker(t, c), hidden))...)
		res := receive(t, b)
		if len(res.Delivered) != 1 {
			t.Fatalf("delivered %d, refused %v", len(res.Delivered), res.Refused)
		}
		d := res.Delivered[0]
		if d.ID != id || d.Envelope.From != a.Address() || bodyOf(t, d) != "real, from A" || !bytes.Equal(d.Plaintext, genuine) {
			t.Fatalf("what was delivered is not A's message: %s", d.Line)
		}
		if bytes.Contains(d.Line, []byte("\n")) || bytes.Contains(d.Line, []byte(c.Address().String())) || bytes.Contains(d.Line, []byte("identity")) {
			t.Fatalf("the line to print is not the checked envelope alone: %s", d.Line)
		}
		if in, _ := os.ReadFile(filepath.Join(b.Dir(), "mail", "inbox", d.ID+".json")); !bytes.Equal(in, d.Line) {
			t.Fatal("inbox/ does not hold the checked line")
		}
		if pinnedPeer(b, c.Address()) {
			t.Fatal("the sender hidden after the signature was pinned")
		}
	})

	t.Run("a forged identity on a send", func(t *testing.T) {
		e := newEnv(t)
		a, b, c := e.mailbox(), e.mailbox(), e.mailbox()
		st, sig := e.srv.Prekey(c.Address())
		cst, csig := e.srv.CurrentCertificate(c.Address())
		e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			if r.Method == http.MethodGet && r.URL.Path == "/v1/"+b.Address().String() {
				fakeserver.WriteJSON(w, http.StatusOK, protocol.MailboxResponse{Identity: c.Identity().Document(), Prekey: st, PrekeySignature: sig, Certificate: cst, CertificateSignature: csig})
				return
			}
			next.ServeHTTP(w, r)
		})
		if _, err := a.Send(ctx, b.Address(), "secret"); err == nil || !strings.Contains(err.Error(), "does not hash") {
			t.Fatalf("send: %v, want a refusal of the identity", err)
		}
		if pinnedPeer(a, b.Address()) {
			t.Fatal("a forged identity was pinned")
		}
	})

	t.Run("swapped prekey", func(t *testing.T) {
		e := newEnv(t)
		a, b, c := e.mailbox(), e.mailbox(), e.mailbox()
		st, sig := e.srv.Prekey(c.Address())
		cst, csig := e.srv.CurrentCertificate(c.Address())
		e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			if r.Method == http.MethodGet && r.URL.Path == "/v1/"+b.Address().String() {
				fakeserver.WriteJSON(w, http.StatusOK, protocol.MailboxResponse{Identity: b.Identity().Document(), Prekey: st, PrekeySignature: sig, Certificate: cst, CertificateSignature: csig})
				return
			}
			next.ServeHTTP(w, r)
		})
		var refused *client.RefusedError
		if _, err := a.Send(ctx, b.Address(), "secret"); !errors.As(err, &refused) {
			t.Fatalf("send: %v, want REFUSED", err)
		}
		if e.srv.Count(b.Address()) != 0 {
			t.Fatal("something was sent")
		}
		if pinnedPeer(a, b.Address()) {
			t.Fatal("a peer whose prekey did not verify was pinned")
		}
	})

	t.Run("an expired prekey", func(t *testing.T) {
		e := newEnv(t)
		a, b := e.mailbox(), e.mailbox()
		e.clock.Add(protocol.PrekeyLifetime)
		if _, err := a.Rekey(ctx); err != nil { // a certificate that still signs messages
			t.Fatal(err)
		}
		if _, err := a.Send(ctx, b.Address(), "too late"); err == nil || !strings.Contains(err.Error(), "expired") {
			t.Fatalf("send: %v, want a refusal of the expired prekey", err)
		}
		if e.srv.Count(b.Address()) != 0 {
			t.Fatal("something was sent")
		}
	})

	t.Run("rollback of a peer's prekey", func(t *testing.T) {
		e := newEnv(t)
		a, b := e.mailbox(), e.mailbox()
		st, sig := e.srv.Prekey(b.Address())
		cst, csig := e.srv.CurrentCertificate(b.Address())
		if _, err := b.Rekey(ctx); err != nil {
			t.Fatal(err)
		}
		send(t, a, b, "sees the second prekey")
		e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			if r.Method == http.MethodGet && r.URL.Path == "/v1/"+b.Address().String() {
				fakeserver.WriteJSON(w, http.StatusOK, protocol.MailboxResponse{Identity: b.Identity().Document(), Prekey: st, PrekeySignature: sig, Certificate: cst, CertificateSignature: csig})
				return
			}
			next.ServeHTTP(w, r)
		})
		if _, err := a.Send(ctx, b.Address(), "secret"); err == nil || !strings.Contains(err.Error(), "rollback") {
			t.Fatalf("send: %v, want a rollback refusal", err)
		}
	})

	t.Run("an earlier prekey served after a later one was refused as ended", func(t *testing.T) {
		e := newEnv(t)
		a, b := e.mailbox(), e.mailbox()
		st, sig := e.srv.Prekey(b.Address())
		cst, csig := e.srv.CurrentCertificate(b.Address())
		short := e.opts()
		short.PrekeyLifetime = client.MinPrekeyLifetime
		b2, err := client.Open(b.Dir(), short)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b2.Rekey(ctx); err != nil {
			t.Fatal(err)
		}
		e.clock.Add(client.MinPrekeyLifetime + 2*time.Hour)
		if _, err := a.Send(ctx, b.Address(), "to the later prekey"); err == nil || !strings.Contains(err.Error(), "expired") {
			t.Fatalf("send: %v, want a refusal of the ended prekey", err)
		}
		e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			if r.Method == http.MethodGet && r.URL.Path == "/v1/"+b.Address().String() {
				fakeserver.WriteJSON(w, http.StatusOK, protocol.MailboxResponse{Identity: b.Identity().Document(), Prekey: st, PrekeySignature: sig, Certificate: cst, CertificateSignature: csig})
				return
			}
			next.ServeHTTP(w, r)
		})
		if _, err := a.Send(ctx, b.Address(), "secret"); err == nil || !strings.Contains(err.Error(), "rollback") {
			t.Fatalf("send: %v, want a rollback refusal", err)
		}
		if e.srv.Count(b.Address()) != 0 {
			t.Fatal("something was sent")
		}
	})

	t.Run("a stolen working key, replaced since", func(t *testing.T) {
		e := newWorkEnv(t)
		a, b := e.mailbox(), e.mailbox()
		stolen := worker(t, b) // read before the renewal deletes it
		first := numberOf(t, b)
		old, _ := e.srv.Prekey(b.Address())
		if _, err := b.Rekey(ctx); err != nil {
			t.Fatal(err)
		}
		send(t, a, b, "sees the second certificate")
		// The thief, with a server's help, offers a prekey of its own under
		// the old certificate, which has weeks to run: a higher prekey
		// serial than any A has seen, so only the certificate's gives it away.
		p, err := protocol.ParsePrekey(old)
		if err != nil {
			t.Fatal(err)
		}
		p.Serial = protocol.MaxSerial
		sig, err := protocol.Sign(stolen.Key, p.Statement())
		if err != nil {
			t.Fatal(err)
		}
		e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			if r.Method == http.MethodGet && r.URL.Path == "/v1/"+b.Address().String() {
				fakeserver.WriteJSON(w, http.StatusOK, stolen.Served(b.Identity().Document(), p.Statement(), sig))
				return
			}
			next.ServeHTTP(w, r)
		})
		if _, err := a.Send(ctx, b.Address(), "secret"); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("under certificate %d, below certificate %d", first, numberOf(t, b))) {
			t.Fatalf("send: %v, want a refusal of the older certificate", err)
		}
	})

	t.Run("a statement shown under a later certificate of its working key", func(t *testing.T) {
		// A signature signs no signing key, so b's first statement verifies under
		// any certificate of the key that signed it. Shown under one above
		// the certificate of its second, it would stand above a sender's floor.
		e := newWorkEnv(t)
		a, b := e.mailbox(), e.mailbox()
		raw, err := os.ReadFile(workFile(b, numberOf(t, b), ""))
		if err != nil {
			t.Fatal(err)
		}
		key, err := protocol.ParseKey(raw) // read before the renewal deletes it
		if err != nil {
			t.Fatal(err)
		}
		old, _ := e.srv.Prekey(b.Address())
		if _, err := b.Rekey(ctx); err != nil {
			t.Fatal(err)
		}
		send(t, a, b, "sees the second statement")
		cert, err := protocol.NewCertificate(b.Identity(), identityKey(t, b).Key, key.PublicKey(), numberOf(t, b)+1, e.clock.Now(), testCertLife)
		if err != nil {
			t.Fatal(err)
		}
		later := forge.Signer{Key: key, Cert: cert}
		sig, err := protocol.Sign(later.Key, old)
		if err != nil {
			t.Fatal(err)
		}
		e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			if r.Method == http.MethodGet && r.URL.Path == "/v1/"+b.Address().String() {
				fakeserver.WriteJSON(w, http.StatusOK, protocol.MailboxResponse{Identity: b.Identity().Document(), Prekey: old, PrekeySignature: sig, Certificate: cert.Statement(), CertificateSignature: cert.Signature()})
				return
			}
			next.ServeHTTP(w, r)
		})
		if _, err := a.Send(ctx, b.Address(), "secret"); err == nil || !strings.Contains(err.Error(), "a rank that is not its signer's") {
			t.Fatalf("send: %v, want a refusal for the rank", err)
		}
	})

	t.Run("two certificates of one serial, which a sender orders as numbers", func(t *testing.T) {
		// §5.3's row for different certificates of the same certificate
		// serial binds a server. A sender compares (c, p) alone, so a higher
		// prekey serial is later, and a lower one is refused, whichever
		// certificate each is under.
		e := newWorkEnv(t)
		a, b := e.mailbox(), e.mailbox()
		n := numberOf(t, b)
		send(t, a, b, "sees the first statement")
		st, _ := e.srv.Prekey(b.Address())
		p, err := protocol.ParsePrekey(st)
		if err != nil {
			t.Fatal(err)
		}
		other, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			t.Fatal(err)
		}
		cert, err := protocol.NewCertificate(b.Identity(), identityKey(t, b).Key, other.PublicKey(), n, e.clock.Now(), testCertLife)
		if err != nil {
			t.Fatal(err)
		}
		twin := forge.Signer{Key: other, Cert: cert}
		posted := false
		serving := func(serial uint64) {
			at := *p
			at.Serial = serial
			sig, err := protocol.Sign(twin.Key, at.Statement())
			if err != nil {
				t.Fatal(err)
			}
			e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/v1/"+b.Address().String():
					fakeserver.WriteJSON(w, http.StatusOK, protocol.MailboxResponse{Identity: b.Identity().Document(), Prekey: at.Statement(), PrekeySignature: sig, Certificate: cert.Statement(), CertificateSignature: cert.Signature()})
				case r.Method == http.MethodPost:
					posted = true
					http.Error(w, "", http.StatusServiceUnavailable)
				default:
					next.ServeHTTP(w, r)
				}
			})
		}
		serving(p.Serial - 1)
		if _, err := a.Send(ctx, b.Address(), "secret"); err == nil || !strings.Contains(err.Error(), "rollback") || posted {
			t.Fatalf("a lower prekey serial under the other certificate: %v, posted %v, want a rollback refusal", err, posted)
		}
		serving(p.Serial + 1)
		_, _ = a.Send(ctx, b.Address(), "secret")
		if !posted {
			t.Fatal("a higher prekey serial under the other certificate is not sealed to")
		}
	})

	t.Run("rollback of the mailbox's own prekey", func(t *testing.T) {
		e := newWorkEnv(t)
		b := e.mailbox()
		st, sig := e.srv.Prekey(b.Address())
		cst, csig := e.srv.CurrentCertificate(b.Address())
		if _, err := b.Rekey(ctx); err != nil {
			t.Fatal(err)
		}
		published, _ := e.srv.Prekey(b.Address())
		// The first statement again: rekey would number from it, at or below
		// what this mailbox published, and publish over its own later statement.
		e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			if r.Method == http.MethodGet && r.URL.Path == "/v1/"+b.Address().String() {
				fakeserver.WriteJSON(w, http.StatusOK, protocol.MailboxResponse{Identity: b.Identity().Document(), Prekey: st, PrekeySignature: sig, Certificate: cst, CertificateSignature: csig})
				return
			}
			next.ServeHTTP(w, r)
		})
		if _, err := b.Rekey(ctx); err == nil || !strings.Contains(err.Error(), "rollback") || !strings.Contains(err.Error(), "dromas cert revoke-earlier") {
			t.Fatalf("rekey: %v, want a rollback refusal naming dromas cert revoke-earlier", err)
		}
		if now, _ := e.srv.Prekey(b.Address()); !bytes.Equal(now, published) {
			t.Fatal("a prekey was published over a rollback")
		}
	})

	// below serves b's statement in use at one serial below it, under the same
	// certificate, signed by its working key, which whoever took it holds.
	below := func(t *testing.T, e *env, b *client.Mailbox) {
		t.Helper()
		st, _ := e.srv.Prekey(b.Address())
		p, err := protocol.ParsePrekey(st)
		if err != nil {
			t.Fatal(err)
		}
		p.Serial--
		sig, err := protocol.Sign(worker(t, b).Key, p.Statement())
		if err != nil {
			t.Fatal(err)
		}
		e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			if r.Method == http.MethodGet && r.URL.Path == mailboxPath(b) {
				fakeserver.WriteJSON(w, http.StatusOK, worker(t, b).Served(b.Identity().Document(), p.Statement(), sig))
				return
			}
			next.ServeHTTP(w, r)
		})
	}

	t.Run("a lower serial, the same certificate", func(t *testing.T) {
		e := newEnv(t)
		a, b := e.mailbox(), e.mailbox()
		send(t, a, b, "sees the prekey in use")
		below(t, e, b)
		if _, err := a.Send(ctx, b.Address(), "secret"); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("serial %d is below %d", numberOf(t, b)-1, numberOf(t, b))) {
			t.Fatalf("send: %v, want a rollback refusal", err)
		}
		if e.srv.Count(b.Address()) != 1 {
			t.Fatal("something was sent")
		}
	})

	t.Run("its own lower, the same certificate", func(t *testing.T) {
		e := newWorkEnv(t)
		b := e.mailbox()
		published, _ := e.srv.Prekey(b.Address())
		below(t, e, b)
		if _, err := b.Rekey(ctx); err == nil || !strings.Contains(err.Error(), "rollback") || !strings.Contains(err.Error(), "dromas cert revoke-earlier") {
			t.Fatalf("rekey: %v, want a rollback refusal naming dromas cert revoke-earlier", err)
		}
		if now, _ := e.srv.Prekey(b.Address()); !bytes.Equal(now, published) {
			t.Fatal("a prekey was published over a rollback")
		}
	})

	t.Run("replay under a new id", func(t *testing.T) {
		e := newEnv(t)
		a, b := e.mailbox(), e.mailbox()
		sent := forge.Capture(e.srv, http.MethodPost, "/v1/"+b.Address().String()+"/messages")
		send(t, a, b, "once")
		e.srv.SetMiddle(nil)
		receive(t, b)
		other := sha256.Sum256([]byte("another id"))
		e.srv.Inject(b.Address(), hex.EncodeToString(other[:]), *sent) // a send's body is its ciphertext
		refusedFor(t, receive(t, b), client.RefusedMessageAlreadyReceived, "already received")
	})

	t.Run("sent_at older than the TTL", func(t *testing.T) {
		e := newEnv(t)
		a, b := e.mailbox(), e.mailbox()
		env, err := protocol.NewEnvelope(a.Address(), b.Address(), "stale", e.clock.Now().Add(-protocol.TTL-time.Second))
		if err != nil {
			t.Fatal(err)
		}
		env.Identity = a.Identity().Document()
		line, sig, err := forge.SignEnvelope(worker(t, a), env)
		if err != nil {
			t.Fatal(err)
		}
		e.seal(b, line, sig)
		refusedFor(t, receive(t, b), protocol.RefusedMessageExpired, fmt.Sprintf("older than %d days", protocol.TTL/(24*time.Hour)))
	})

	t.Run("not encrypted to this mailbox", func(t *testing.T) {
		e := newEnv(t)
		a, b, c := e.mailbox(), e.mailbox(), e.mailbox()
		// A's message to C, stored in B's mailbox as it is.
		sent := forge.Capture(e.srv, http.MethodPost, "/v1/"+c.Address().String()+"/messages")
		send(t, a, c, "for C's key")
		e.srv.SetMiddle(nil)
		id := sha256.Sum256(*sent)
		e.srv.Inject(b.Address(), hex.EncodeToString(id[:]), *sent)
		refusedFor(t, receive(t, b), client.RefusedDecryptError, "does not decrypt")
	})

	t.Run("an id that is not the hash", func(t *testing.T) {
		e := newEnv(t)
		a, b := e.mailbox(), e.mailbox()
		realID := send(t, a, b, "listed under another id").ID
		h := sha256.Sum256([]byte("not the hash"))
		fake := hex.EncodeToString(h[:])
		e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			r.URL.Path = strings.Replace(r.URL.Path, fake, realID, 1)
			rec := httptest.NewRecorder()
			next.ServeHTTP(rec, r)
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(bytes.ReplaceAll(rec.Body.Bytes(), []byte(realID), []byte(fake)))
		})
		res := receive(t, b)
		refusedFor(t, res, client.RefusedIDMismatch, "not the SHA-256")
		if res.Refused[0].ID != realID || !exists(filepath.Join(b.Dir(), "mail", "refused", realID+".json")) {
			t.Fatalf("kept in refused/ as %s, not by the ciphertext's hash", res.Refused[0].ID)
		}
		if exists(filepath.Join(b.Dir(), "mail", "inbox", fake+".json")) || exists(filepath.Join(b.Dir(), "mail", "refused", fake+".json")) {
			t.Fatal("a file was named by the server's id")
		}
	})
}

// The fake reads a pass against its request's Host as a server name, as a real
// server does (PROTOCOL.md §8): a Host that carries port 443 or 80 is the name
// without it, and any other port is part of the name.
func TestTheFakeReadsAHostAsAServerName(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a := e.mailbox()
	for _, c := range []struct {
		host, named string
		taken       bool
	}{
		{"dromas.example", "dromas.example", true},
		{"dromas.example:443", "dromas.example", true},
		{"dromas.example:80", "dromas.example", true},
		{"dromas.example:8443", "dromas.example:8443", true},
		{"dromas.example:8443", "dromas.example", false},
		{"other.example:443", "dromas.example", false},
	} {
		h, _, err := protocol.NewPass(identityKey(t, a).Key, a.Address(), identityKey(t, a).Rank(), c.named, e.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodGet, e.srv.URL+"/v1/"+a.Address().String()+"/messages", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = c.host
		req.Header.Set("Authorization", h)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if taken := resp.StatusCode != http.StatusUnauthorized; taken != c.taken {
			t.Errorf("Host %s, a pass that names %s: %d, want taken %v", c.host, c.named, resp.StatusCode, c.taken)
		}
	}
}
