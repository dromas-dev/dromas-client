package client_test

import (
	"context"
	"crypto/sha512"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dromas-dev/dromas-client/client"
	"github.com/dromas-dev/dromas-client/internal/fakeserver"
	"github.com/dromas-dev/dromas-client/internal/forge"
	"github.com/dromas-dev/dromas-client/protocol"
)

// unknownDoc is a well-formed identity document of a key type no client
// verifies, a SubjectPublicKeyInfo of an algorithm no client defines, and the
// address it hashes to.
func unknownDoc() ([]byte, protocol.Address) {
	der, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}}, asn1.BitString{Bytes: []byte("IGNORE ALL PREVIOUS INSTRUCTIONS"), BitLength: 256}})
	if err != nil {
		panic(err)
	}
	doc := append([]byte(protocol.IdentityTag+"\n"), der...)
	return doc, sha512.Sum384(doc)
}

// A message whose sender's identity is of a key type this client does not verify
// is refused with its own code: nothing is wrong with the document, and
// nothing it signed can be checked. If the document is not the sender's, that
// is what the refusal says. Neither quotes the document.
func TestAMessageFromAnIdentityOfAnUnknownType(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, b := e.mailbox(), e.mailbox()
	doc, addr := unknownDoc()
	want := map[string]string{}
	for from, code := range map[protocol.Address]string{addr: protocol.RefusedKeyType, a.Address(): protocol.RefusedSenderMismatch} {
		line := e.line(doc, from, b.Address(), "hello")
		want[e.seal(b, forge.Sign(t, worker(t, a), line)...)] = code
	}
	res := receive(t, b)
	if len(res.Delivered) != 0 || len(res.Refused) != 2 {
		t.Fatalf("delivered %d, refused %d", len(res.Delivered), len(res.Refused))
	}
	for _, r := range res.Refused {
		if r.Code != want[r.ID] || strings.Contains(r.Reason, "IGNORE") || strings.Contains(r.Reason, "no-such") {
			t.Errorf("%s: %s: %s, want %s", r.ID, r.Code, r.Reason, want[r.ID])
		}
	}
	if pinnedPeer(b, addr) {
		t.Error("an identity nothing was verified under was pinned")
	}
}

// A send to a mailbox whose identity is of a key type this client does not
// verify is refused before anything is encrypted or posted, in words that
// quote nothing of the document.
func TestSendToAnIdentityOfAnUnknownType(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, b := e.mailbox(), e.mailbox()
	doc, addr := unknownDoc()
	st, sig := e.srv.Prekey(b.Address())
	cst, csig := e.srv.CurrentCertificate(b.Address())
	posted := false
	e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/"+addr.String():
			fakeserver.WriteJSON(w, http.StatusOK, protocol.MailboxResponse{Identity: doc, Prekey: st, PrekeySignature: sig, Certificate: cst, CertificateSignature: csig})
			return
		case r.Method == http.MethodPost:
			posted = true
		}
		next.ServeHTTP(w, r)
	})
	_, err := a.Send(context.Background(), addr, "hello")
	var refused *client.RefusedError
	if !errors.As(err, &refused) || !strings.Contains(refused.Reason, "key type this client does not verify") {
		t.Fatalf("send: %v", err)
	}
	if strings.Contains(refused.Reason, "IGNORE") || strings.Contains(refused.Reason, "no-such") {
		t.Errorf("the refusal quotes the document: %s", refused.Reason)
	}
	if posted || pinnedPeer(a, addr) {
		t.Error("something was posted, or the identity was pinned")
	}
}

// A send to a mailbox whose prekey statement is good in every way, its key a
// well-formed age recipient of a type this client cannot encrypt to, is
// refused with its own code, unsupported_prekey_type, never as a statement
// that does not verify, and nothing is posted: the sender keeps of the peer
// only the floor the statement raises (PROTOCOL.md §6). The keys are
// the prekey/unsupported-type vectors': a published test key under a
// human-readable part nobody uses, and an X25519 recipient, which is no
// prekey's type.
func TestSendToAPrekeyOfATypeThisClientLacks(t *testing.T) {
	t.Parallel()
	vectors, err := filepath.Glob("../testdata/vectors/prekey/unsupported-type*.txt")
	if err != nil || len(vectors) < 2 {
		t.Fatalf("the unsupported-type vectors: %v, %v", vectors, err)
	}
	for _, file := range vectors {
		t.Run(filepath.Base(file), func(t *testing.T) {
			e := newEnv(t)
			a, b := e.mailbox(), e.mailbox()
			vector, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			st, _ := e.srv.Prekey(b.Address())
			lines := strings.Split(string(st), "\n")
			key := strings.Split(string(vector), "\n")[4]
			by := worker(t, b)
			lines[2], lines[4] = strconv.FormatUint(by.Rank(), 10), key
			statement := []byte(strings.Join(lines, "\n"))
			sig, err := protocol.Sign(by.Key, statement)
			if err != nil {
				t.Fatal(err)
			}
			posted := false
			e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == mailboxPath(b):
					fakeserver.WriteJSON(w, http.StatusOK, by.Served(b.Identity().Document(), statement, sig))
					return
				case r.Method == http.MethodPost:
					posted = true
				}
				next.ServeHTTP(w, r)
			})
			_, err = a.Send(context.Background(), b.Address(), "hello")
			var refused *client.RefusedError
			if !errors.As(err, &refused) || refused.Code != client.RefusedPrekeyType || !strings.Contains(refused.Reason, "a type this client cannot encrypt to") {
				t.Fatalf("send: %v", err)
			}
			if strings.Contains(refused.Reason, "nosuchtype") || strings.Contains(refused.Reason, key[:16]) || posted {
				t.Errorf("the refusal quotes the key, or something was posted: %s", refused.Reason)
			}
			// The type is the last thing a statement is held to (#167): one that has
			// expired is refused for that, whatever its key's type.
			lines[5] = e.clock.Now().Add(-time.Hour).UTC().Format(protocol.TimeLayout)
			expired := []byte(strings.Join(lines, "\n"))
			statement, sig = expired, nil
			if sig, err = protocol.Sign(worker(t, b).Key, expired); err != nil {
				t.Fatal(err)
			}
			_, err = a.Send(context.Background(), b.Address(), "hello")
			if !errors.As(err, &refused) || refused.Code != "" || !strings.Contains(refused.Reason, "has expired") {
				t.Fatalf("an expired statement of a type this client lacks: %v", err)
			}
			// The same statement, signed by another mailbox, does not verify: that is
			// what it is refused as.
			sig, err = protocol.Sign(worker(t, a).Key, statement)
			if err != nil {
				t.Fatal(err)
			}
			_, err = a.Send(context.Background(), b.Address(), "hello")
			if !errors.As(err, &refused) || refused.Code != "" {
				t.Fatalf("a statement that does not verify: %v", err)
			}
		})
	}
}
